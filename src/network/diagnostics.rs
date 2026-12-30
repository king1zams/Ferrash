//! Smart Connection Diagnostics engine for Ferrash (Windows).
//!
//! Provides:
//! - Structured diagnostic stages (`Discovery` -> `AddressResolution` -> `TcpConnection` ->
//!   `TlsHandshake` -> `ApplicationHandshake` -> `TransferInitialization` -> `Ready`).
//! - Stable machine-readable diagnostic error codes decoupled from localized UI strings.
//! - Multi-candidate IPv4/IPv6 ordering, IPv6 link-local scope validation, and bounded fallback.
//! - Stage-aware classification preserving original OS/networking errors without leaking secrets.
//! - Safe, read-only `run_connection_diagnostics()` probe and bounded retry policy.

use crate::config::{AppConfig, AppLanguage};
use crate::models::device::Device;
use crate::network::connection::{LocalIdentity, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT};
use crate::network::errors::{log_security_or_net, ErrorCode, FerrashError};
use crate::network::protocol::{
    is_compatible_protocol, read_frame, sanitize_device_name, validate_device_id, write_frame,
    ProtocolError, ProtocolMessage, STAGE3_CAPABILITIES,
};
use crate::network::protocol_v2::{
    read_v2_frame_into, write_v2_json, MsgType, SessionClose, SessionHello, V2FrameBody, ALPN_V1,
    ALPN_V2, DEFAULT_CHUNK_BYTES, FLAG_END_STREAM, MAX_CHUNK_BYTES, MIN_CHUNK_BYTES,
    PROTOCOL_V2_MINOR, V2_CAPABILITIES,
};
use crate::network::tls::{
    build_tls_connector_with_alpn, ferrash_server_name, generate_csprng_hex_256, TlsIdentity,
};
use crate::network::v2_engine::graceful_tls_shutdown;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::time::timeout;
use uuid::Uuid;

/// Maximum candidate IP addresses attempted sequentially per connection.
pub const MAX_CANDIDATE_ATTEMPTS: usize = 4;
/// Bounded automatic retry count for transient transport failures.
pub const MAX_TRANSIENT_RETRIES: u8 = 1;

/// Ordered stages of the Ferrash connection lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiagnosticStage {
    Discovery,
    AddressResolution,
    TcpConnection,
    TlsHandshake,
    ApplicationHandshake,
    TransferInitialization,
    Ready,
}

impl DiagnosticStage {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Discovery => "DISCOVERY",
            Self::AddressResolution => "ADDRESS_RESOLUTION",
            Self::TcpConnection => "TCP_CONNECTION",
            Self::TlsHandshake => "TLS_HANDSHAKE",
            Self::ApplicationHandshake => "APPLICATION_HANDSHAKE",
            Self::TransferInitialization => "TRANSFER_INITIALIZATION",
            Self::Ready => "READY",
        }
    }

    /// 0-based pipeline index for the 6-step visual status bar.
    pub const fn step_index(self) -> usize {
        match self {
            Self::Discovery => 0,
            Self::AddressResolution => 1,
            Self::TcpConnection => 2,
            Self::TlsHandshake => 3,
            Self::ApplicationHandshake => 4,
            Self::TransferInitialization => 5,
            Self::Ready => 5,
        }
    }
}

/// Stable machine-readable diagnostic error codes synchronized with Android `DiagnosticErrorCode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiagnosticErrorCode {
    Ok,

    // A. Discovery
    DiscNotFound,
    DiscTimeout,
    DiscInvalidRecord,
    DiscDeviceUnavailable,
    DiscRegisterFailed,

    // B. Address Resolution
    AddrNoUsableIp,
    AddrIpv4Failed,
    AddrIpv6Failed,
    AddrIpv6LinkLocalNoScope,
    AddrInvalidEndpoint,

    // C. TCP Connection
    TcpTimeout,
    TcpRefused,
    TcpNetUnreachable,
    TcpHostUnreachable,
    TcpReset,
    TcpAborted,
    TcpPermissionDenied,
    TcpSocketError,

    // D. TLS Handshake
    TlsTimeout,
    TlsCertValidationFailed,
    TlsFingerprintMismatch,
    TlsUnsupportedConfig,
    TlsPeerDisconnected,

    // E. Application Handshake
    HsInvalidProtocolVersion,
    HsInvalidMessage,
    HsUnexpectedMessage,
    HsTimeout,
    HsPeerClosed,
    HsAuthOrTrustFailed,

    // F. Transfer Initialization & Resume
    TxReceiverNotReady,
    TxRejected,
    TxDestinationUnavailable,
    TxInsufficientStorage,
    TxFilePermissionFailed,
    TransferInterrupted,
    ResumeUnavailable,
    ResumeSourceChanged,
    ResumePartialMissing,
    ResumePartialCorrupted,
    ResumeInvalidOffset,
    ResumeExpired,
}

impl DiagnosticErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::DiscNotFound => "DISC_NOT_FOUND",
            Self::DiscTimeout => "DISC_TIMEOUT",
            Self::DiscInvalidRecord => "DISC_INVALID_RECORD",
            Self::DiscDeviceUnavailable => "DISC_DEVICE_UNAVAILABLE",
            Self::DiscRegisterFailed => "DISC_REGISTER_FAILED",
            Self::AddrNoUsableIp => "ADDR_NO_USABLE_IP",
            Self::AddrIpv4Failed => "ADDR_IPV4_FAILED",
            Self::AddrIpv6Failed => "ADDR_IPV6_FAILED",
            Self::AddrIpv6LinkLocalNoScope => "ADDR_IPV6_LINK_LOCAL_NO_SCOPE",
            Self::AddrInvalidEndpoint => "ADDR_INVALID_ENDPOINT",
            Self::TcpTimeout => "TCP_TIMEOUT",
            Self::TcpRefused => "TCP_REFUSED",
            Self::TcpNetUnreachable => "TCP_NET_UNREACHABLE",
            Self::TcpHostUnreachable => "TCP_HOST_UNREACHABLE",
            Self::TcpReset => "TCP_RESET",
            Self::TcpAborted => "TCP_ABORTED",
            Self::TcpPermissionDenied => "TCP_PERMISSION_DENIED",
            Self::TcpSocketError => "TCP_SOCKET_ERROR",
            Self::TlsTimeout => "TLS_TIMEOUT",
            Self::TlsCertValidationFailed => "TLS_CERT_VALIDATION_FAILED",
            Self::TlsFingerprintMismatch => "TLS_FINGERPRINT_MISMATCH",
            Self::TlsUnsupportedConfig => "TLS_UNSUPPORTED_CONFIG",
            Self::TlsPeerDisconnected => "TLS_PEER_DISCONNECTED",
            Self::HsInvalidProtocolVersion => "HS_INVALID_PROTOCOL_VERSION",
            Self::HsInvalidMessage => "HS_INVALID_MESSAGE",
            Self::HsUnexpectedMessage => "HS_UNEXPECTED_MESSAGE",
            Self::HsTimeout => "HS_TIMEOUT",
            Self::HsPeerClosed => "HS_PEER_CLOSED",
            Self::HsAuthOrTrustFailed => "HS_AUTH_OR_TRUST_FAILED",
            Self::TxReceiverNotReady => "TX_RECEIVER_NOT_READY",
            Self::TxRejected => "TX_REJECTED",
            Self::TxDestinationUnavailable => "TX_DESTINATION_UNAVAILABLE",
            Self::TxInsufficientStorage => "TX_INSUFFICIENT_STORAGE",
            Self::TxFilePermissionFailed => "TX_FILE_PERMISSION_FAILED",
            Self::TransferInterrupted => "TRANSFER_INTERRUPTED",
            Self::ResumeUnavailable => "RESUME_UNAVAILABLE",
            Self::ResumeSourceChanged => "RESUME_SOURCE_CHANGED",
            Self::ResumePartialMissing => "RESUME_PARTIAL_MISSING",
            Self::ResumePartialCorrupted => "RESUME_PARTIAL_CORRUPTED",
            Self::ResumeInvalidOffset => "RESUME_INVALID_OFFSET",
            Self::ResumeExpired => "RESUME_EXPIRED",
        }
    }

    pub const fn stage(self) -> DiagnosticStage {
        match self {
            Self::Ok => DiagnosticStage::Ready,
            Self::DiscNotFound
            | Self::DiscTimeout
            | Self::DiscInvalidRecord
            | Self::DiscDeviceUnavailable
            | Self::DiscRegisterFailed => DiagnosticStage::Discovery,
            Self::AddrNoUsableIp
            | Self::AddrIpv4Failed
            | Self::AddrIpv6Failed
            | Self::AddrIpv6LinkLocalNoScope
            | Self::AddrInvalidEndpoint => DiagnosticStage::AddressResolution,
            Self::TcpTimeout
            | Self::TcpRefused
            | Self::TcpNetUnreachable
            | Self::TcpHostUnreachable
            | Self::TcpReset
            | Self::TcpAborted
            | Self::TcpPermissionDenied
            | Self::TcpSocketError => DiagnosticStage::TcpConnection,
            Self::TlsTimeout
            | Self::TlsCertValidationFailed
            | Self::TlsFingerprintMismatch
            | Self::TlsUnsupportedConfig
            | Self::TlsPeerDisconnected => DiagnosticStage::TlsHandshake,
            Self::HsInvalidProtocolVersion
            | Self::HsInvalidMessage
            | Self::HsUnexpectedMessage
            | Self::HsTimeout
            | Self::HsPeerClosed
            | Self::HsAuthOrTrustFailed => DiagnosticStage::ApplicationHandshake,
            Self::TxReceiverNotReady
            | Self::TxRejected
            | Self::TxDestinationUnavailable
            | Self::TxInsufficientStorage
            | Self::TxFilePermissionFailed
            | Self::TransferInterrupted
            | Self::ResumeUnavailable
            | Self::ResumeSourceChanged
            | Self::ResumePartialMissing
            | Self::ResumePartialCorrupted
            | Self::ResumeInvalidOffset
            | Self::ResumeExpired => DiagnosticStage::TransferInitialization,
        }
    }

    /// Retry policy: only transient transport / peer-interruption errors are retryable.
    /// Security failures, incompatible protocols, invalid addresses, and user rejections are NEVER retried.
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::DiscTimeout
                | Self::TcpTimeout
                | Self::TcpRefused
                | Self::TcpReset
                | Self::TcpAborted
                | Self::TlsTimeout
                | Self::TlsPeerDisconnected
                | Self::HsTimeout
                | Self::HsPeerClosed
                | Self::TransferInterrupted
        )
    }

    /// Suggested bounded backoff delay when automatic retry is allowed.
    /// Returns `None` if automatic retry MUST NOT be attempted.
    pub const fn auto_retry_backoff(self) -> Option<Duration> {
        match self {
            Self::TcpTimeout => Some(Duration::from_millis(400)),
            Self::TcpRefused => Some(Duration::from_millis(800)),
            Self::TcpReset | Self::TcpAborted => Some(Duration::from_millis(500)),
            _ => None,
        }
    }
}

/// Non-sensitive technical details preserved for diagnostics and expandable UI inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TechnicalDiagnosticDetails {
    pub destination_ip: Option<String>,
    pub address_family: Option<String>,
    pub destination_port: Option<u16>,
    pub local_interface: Option<String>,
    pub local_ip: Option<String>,
    pub attempted_candidates: Vec<String>,
    pub protocol_version: Option<String>,
    pub os_error: Option<String>,
    pub elapsed_ms: u64,
}

/// Individual step result produced by read-only `Run Diagnostics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCheckItem {
    pub stage: DiagnosticStage,
    pub label: String,
    pub passed: bool,
    pub detail: String,
    pub error_code: DiagnosticErrorCode,
}

/// Centralized structured diagnostic result passed from networking layer to UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionDiagnostic {
    pub connection_id: String,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub stage: DiagnosticStage,
    pub error_code: DiagnosticErrorCode,
    pub title: String,
    pub description: String,
    pub suggested_action: String,
    pub technical_details: String,
    pub technical: TechnicalDiagnosticDetails,
    pub is_retryable: bool,
    pub timestamp_ms: u64,
    pub checks: Vec<DiagnosticCheckItem>,
}

impl ConnectionDiagnostic {
    pub fn is_success(&self) -> bool {
        self.error_code == DiagnosticErrorCode::Ok && self.stage == DiagnosticStage::Ready
    }

    /// Constructs a structured diagnostic localized strictly from `error_code` (never by parsing strings).
    pub fn from_code(
        lang: AppLanguage,
        connection_id: String,
        device_id: Option<String>,
        device_name: Option<String>,
        error_code: DiagnosticErrorCode,
        technical: TechnicalDiagnosticDetails,
        raw_technical_error: impl Into<String>,
    ) -> Self {
        let stage = error_code.stage();
        let (title, description, suggested_action) = localized_copy(lang, error_code);
        let raw_err = sanitize_technical_detail(&raw_technical_error.into());
        let mut tech = technical;
        if tech.os_error.is_none() && !raw_err.is_empty() {
            tech.os_error = Some(raw_err.clone());
        }

        Self {
            connection_id,
            device_id,
            device_name,
            stage,
            error_code,
            title: title.to_string(),
            description: description.to_string(),
            suggested_action: suggested_action.to_string(),
            technical_details: raw_err,
            technical: tech,
            is_retryable: error_code.is_retryable(),
            timestamp_ms: now_unix_ms(),
            checks: Vec::new(),
        }
    }

    /// Re-localizes user-facing title/description/suggested_action when user switches language.
    pub fn relocalized(&self, lang: AppLanguage) -> Self {
        let (title, description, suggested_action) = localized_copy(lang, self.error_code);
        let mut cloned = self.clone();
        cloned.title = title.to_string();
        cloned.description = description.to_string();
        cloned.suggested_action = suggested_action.to_string();
        cloned
    }
}

/// Parsed and validated destination candidate retaining IPv6 link-local scope IDs when present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCandidate {
    pub raw: String,
    pub socket_addr: SocketAddr,
    pub address_family: &'static str,
    pub priority: u8,
}

/// Validates and orders candidate IP strings (`IPv4`, `IPv6`, or scoped `fe80::...%scope`).
///
/// Ordering:
/// 0. Private/LAN IPv4 (excluding loopback, link-local 169.254/16, and CGNAT/Tailscale 100.64/10)
/// 1. Global/ULA IPv6 (excluding loopback, link-local, and Tailscale ULA `fd7a:115c:a1e0::/48`)
/// 2. CGNAT/Tailscale IPv4 (`100.64.0.0/10`)
/// 3. Tailscale IPv6 (`fd7a:115c:a1e0::/48`)
/// 4. Scoped IPv6 link-local (`fe80::%scope_id`)
/// 5. IPv4 link-local (`169.254.0.0/16`)
///
/// Bare IPv6 link-local without a scope identifier is explicitly rejected with
/// `DiagnosticErrorCode::AddrIpv6LinkLocalNoScope`.
pub fn parse_and_order_candidates(
    raw_candidates: &[String],
    port: u16,
) -> Result<Vec<ResolvedCandidate>, (DiagnosticErrorCode, String)> {
    if !AppConfig::is_valid_port(port) {
        return Err((
            DiagnosticErrorCode::AddrInvalidEndpoint,
            format!("Invalid destination port {port}; expected 1024..=65535."),
        ));
    }

    if raw_candidates.is_empty() {
        return Err((
            DiagnosticErrorCode::AddrNoUsableIp,
            "No destination IP addresses were provided.".to_string(),
        ));
    }

    let mut resolved = Vec::new();
    let mut saw_unscoped_ll_v6 = false;
    let mut saw_v6_parse_err = false;
    let mut saw_v4_parse_err = false;

    for raw in raw_candidates {
        let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
        if trimmed.is_empty() {
            continue;
        }

        match parse_single_candidate(trimmed, port) {
            Ok(Some(cand)) => {
                if !resolved
                    .iter()
                    .any(|existing: &ResolvedCandidate| existing.socket_addr == cand.socket_addr)
                {
                    resolved.push(cand);
                }
            }
            Ok(None) => {}
            Err(DiagnosticErrorCode::AddrIpv6LinkLocalNoScope) => {
                saw_unscoped_ll_v6 = true;
            }
            Err(DiagnosticErrorCode::AddrIpv6Failed) => {
                saw_v6_parse_err = true;
            }
            Err(DiagnosticErrorCode::AddrIpv4Failed) => {
                saw_v4_parse_err = true;
            }
            Err(_) => {}
        }
    }

    resolved.sort_by_key(|c| c.priority);
    resolved.truncate(MAX_CANDIDATE_ATTEMPTS);

    if resolved.is_empty() {
        if saw_unscoped_ll_v6 {
            return Err((
                DiagnosticErrorCode::AddrIpv6LinkLocalNoScope,
                "Destination only provided an IPv6 link-local address (fe80::) without a network interface scope ID.".to_string(),
            ));
        }
        if saw_v6_parse_err && !saw_v4_parse_err {
            return Err((
                DiagnosticErrorCode::AddrIpv6Failed,
                "Destination IPv6 address is invalid or unroutable.".to_string(),
            ));
        }
        if saw_v4_parse_err && !saw_v6_parse_err {
            return Err((
                DiagnosticErrorCode::AddrIpv4Failed,
                "Destination IPv4 address is invalid or unroutable.".to_string(),
            ));
        }
        return Err((
            DiagnosticErrorCode::AddrNoUsableIp,
            "No usable IPv4 or IPv6 address found for this device.".to_string(),
        ));
    }

    Ok(resolved)
}

fn parse_single_candidate(
    trimmed: &str,
    port: u16,
) -> Result<Option<ResolvedCandidate>, DiagnosticErrorCode> {
    if let Some((addr_part, scope_part)) = trimmed.split_once('%') {
        let v6: Ipv6Addr = addr_part
            .parse()
            .map_err(|_| DiagnosticErrorCode::AddrIpv6Failed)?;
        if v6.is_unspecified() || v6.is_multicast() {
            return Ok(None);
        }
        let scope_id = resolve_ipv6_scope_id(scope_part)
            .ok_or(DiagnosticErrorCode::AddrIpv6LinkLocalNoScope)?;
        let sa = SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id));
        let priority = if is_ipv6_link_local(&v6) { 4 } else { 1 };
        return Ok(Some(ResolvedCandidate {
            raw: trimmed.to_string(),
            socket_addr: sa,
            address_family: "IPv6",
            priority,
        }));
    }

    let ip: IpAddr = trimmed.parse().map_err(|_| {
        if trimmed.contains(':') {
            DiagnosticErrorCode::AddrIpv6Failed
        } else {
            DiagnosticErrorCode::AddrIpv4Failed
        }
    })?;

    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() {
                return Ok(None);
            }
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
            let priority = if v4.is_loopback() {
                6
            } else if v4.is_link_local() {
                5
            } else if is_cgnat {
                2
            } else {
                0
            };
            Ok(Some(ResolvedCandidate {
                raw: v4.to_string(),
                socket_addr: SocketAddr::new(IpAddr::V4(v4), port),
                address_family: "IPv4",
                priority,
            }))
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return Ok(None);
            }
            if is_ipv6_link_local(&v6) {
                return Err(DiagnosticErrorCode::AddrIpv6LinkLocalNoScope);
            }
            let segs = v6.segments();
            let is_tailscale_ula =
                segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0;
            let priority = if v6.is_loopback() {
                6
            } else if is_tailscale_ula {
                3
            } else {
                1
            };
            Ok(Some(ResolvedCandidate {
                raw: v6.to_string(),
                socket_addr: SocketAddr::new(IpAddr::V6(v6), port),
                address_family: "IPv6",
                priority,
            }))
        }
    }
}

fn is_ipv6_link_local(v6: &Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

fn resolve_ipv6_scope_id(scope: &str) -> Option<u32> {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(numeric) = trimmed.parse::<u32>() {
        return (numeric > 0).then_some(numeric);
    }
    // Try resolving interface name via if-addrs / OS index if non-numeric.
    None
}

/// Classifies an OS TCP connect `std::io::Error` into an exact `DiagnosticErrorCode`.
pub fn classify_tcp_io_error(err: &std::io::Error) -> DiagnosticErrorCode {
    match err.kind() {
        ErrorKind::ConnectionRefused => DiagnosticErrorCode::TcpRefused,
        ErrorKind::TimedOut => DiagnosticErrorCode::TcpTimeout,
        ErrorKind::NetworkUnreachable => DiagnosticErrorCode::TcpNetUnreachable,
        ErrorKind::HostUnreachable | ErrorKind::AddrNotAvailable => {
            DiagnosticErrorCode::TcpHostUnreachable
        }
        ErrorKind::ConnectionReset => DiagnosticErrorCode::TcpReset,
        ErrorKind::ConnectionAborted => DiagnosticErrorCode::TcpAborted,
        ErrorKind::PermissionDenied => DiagnosticErrorCode::TcpPermissionDenied,
        _ => {
            // Check raw Windows WSA error codes for higher precision on Windows 10/11.
            match err.raw_os_error() {
                Some(10061) => DiagnosticErrorCode::TcpRefused,       // WSAECONNREFUSED
                Some(10060) => DiagnosticErrorCode::TcpTimeout,       // WSAETIMEDOUT
                Some(10051) => DiagnosticErrorCode::TcpNetUnreachable, // WSAENETUNREACH
                Some(10065) => DiagnosticErrorCode::TcpHostUnreachable, // WSAEHOSTUNREACH
                Some(10054) => DiagnosticErrorCode::TcpReset,         // WSAECONNRESET
                Some(10053) => DiagnosticErrorCode::TcpAborted,       // WSAECONNABORTED
                Some(10013) => DiagnosticErrorCode::TcpPermissionDenied, // WSAEACCES
                _ => DiagnosticErrorCode::TcpSocketError,
            }
        }
    }
}

/// Classifies a TLS handshake error (ONLY called after TCP connection succeeded!).
pub fn classify_tls_error(err: &std::io::Error) -> DiagnosticErrorCode {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("fingerprint") || msg.contains("pinned") || msg.contains("mismatch") {
        return DiagnosticErrorCode::TlsFingerprintMismatch;
    }
    if msg.contains("certificate") || msg.contains("cert") || msg.contains("expired") {
        return DiagnosticErrorCode::TlsCertValidationFailed;
    }
    if msg.contains("protocol version")
        || msg.contains("cipher")
        || msg.contains("handshake failure")
        || msg.contains("unsupported")
    {
        return DiagnosticErrorCode::TlsUnsupportedConfig;
    }
    if err.kind() == ErrorKind::TimedOut || msg.contains("timed out") {
        return DiagnosticErrorCode::TlsTimeout;
    }
    if matches!(
        err.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
    ) || msg.contains("eof")
        || msg.contains("close")
    {
        return DiagnosticErrorCode::TlsPeerDisconnected;
    }
    DiagnosticErrorCode::TlsCertValidationFailed
}

/// Maps a Protocol v2 `FerrashError` to a structured `DiagnosticErrorCode`.
pub fn classify_ferrash_error(err: &FerrashError) -> DiagnosticErrorCode {
    match err.code {
        ErrorCode::ConnRefused => DiagnosticErrorCode::TcpRefused,
        ErrorCode::ConnTimeout => DiagnosticErrorCode::TcpTimeout,
        ErrorCode::HostUnreachable => DiagnosticErrorCode::TcpHostUnreachable,
        ErrorCode::TlsHandshakeFailed => {
            let lower = err.message.to_ascii_lowercase();
            if lower.contains("protocol") || lower.contains("cipher") || lower.contains("unsupported") {
                DiagnosticErrorCode::TlsUnsupportedConfig
            } else if lower.contains("timed out") || lower.contains("timeout") {
                DiagnosticErrorCode::TcpTimeout
            } else if lower.contains("refused") {
                DiagnosticErrorCode::TcpRefused
            } else if lower.contains("unreachable") {
                DiagnosticErrorCode::TcpHostUnreachable
            } else if lower.contains("fingerprint") || lower.contains("mismatch") {
                DiagnosticErrorCode::TlsFingerprintMismatch
            } else if lower.contains("cert") || lower.contains("expired") {
                DiagnosticErrorCode::TlsCertValidationFailed
            } else {
                DiagnosticErrorCode::TlsPeerDisconnected
            }
        }
        ErrorCode::FingerprintMismatch => DiagnosticErrorCode::TlsFingerprintMismatch,
        ErrorCode::CertExpiredOrNotYetValid => DiagnosticErrorCode::TlsCertValidationFailed,
        ErrorCode::AuthFailed | ErrorCode::TrustRevoked => {
            DiagnosticErrorCode::HsAuthOrTrustFailed
        }
        ErrorCode::UnsupportedVersion => DiagnosticErrorCode::HsInvalidProtocolVersion,
        ErrorCode::MalformedFrame => DiagnosticErrorCode::HsInvalidMessage,
        ErrorCode::UnexpectedMessage => DiagnosticErrorCode::HsUnexpectedMessage,
        ErrorCode::ReceiverUnavailable => DiagnosticErrorCode::TxReceiverNotReady,
        ErrorCode::ReceiverRejected => DiagnosticErrorCode::TxRejected,
        ErrorCode::ApprovalTimeout => DiagnosticErrorCode::HsTimeout,
        ErrorCode::InsufficientStorage => DiagnosticErrorCode::TxInsufficientStorage,
        ErrorCode::InvalidPathOrFilename | ErrorCode::StorageIoError => {
            DiagnosticErrorCode::TxFilePermissionFailed
        }
        ErrorCode::DuplicateTransfer => DiagnosticErrorCode::TxDestinationUnavailable,
        ErrorCode::TransferInterrupted => DiagnosticErrorCode::TransferInterrupted,
        ErrorCode::ResumeExpired => DiagnosticErrorCode::ResumeExpired,
        ErrorCode::ResumeTokenInvalid | ErrorCode::ResumeInProgress => {
            DiagnosticErrorCode::ResumeUnavailable
        }
        ErrorCode::ResumeManifestMismatch => {
            let lower = err.message.to_ascii_lowercase();
            if lower.contains("source") || lower.contains("changed") || lower.contains("size") {
                DiagnosticErrorCode::ResumeSourceChanged
            } else {
                DiagnosticErrorCode::ResumeUnavailable
            }
        }
        ErrorCode::ResumePrefixMismatch => {
            let lower = err.message.to_ascii_lowercase();
            if lower.contains("missing") || lower.contains("not found") {
                DiagnosticErrorCode::ResumePartialMissing
            } else if lower.contains("length") || lower.contains("offset") || lower.contains("invalid") {
                DiagnosticErrorCode::ResumeInvalidOffset
            } else if lower.contains("source") {
                DiagnosticErrorCode::ResumeSourceChanged
            } else {
                DiagnosticErrorCode::ResumePartialCorrupted
            }
        }
        _ => DiagnosticErrorCode::TxDestinationUnavailable,
    }
}

/// Detects the primary active non-loopback local interface name & IP for diagnostics.
pub fn detect_local_interface_info() -> Option<(String, String)> {
    let interfaces = local_ip_address::list_afinet_netifas().ok()?;
    let mut lan_fallback: Option<(String, String)> = None;
    let mut vpn_fallback: Option<(String, String)> = None;
    for (name, ip) in interfaces {
        match ip {
            IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() => {
                let octets = v4.octets();
                let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
                let lower = name.to_ascii_lowercase();
                if !is_cgnat && (lower.contains("wi-fi") || lower.contains("wifi") || lower.contains("wlan")) {
                    return Some((name, v4.to_string()));
                }
                if !is_cgnat {
                    lan_fallback.get_or_insert_with(|| (name, v4.to_string()));
                } else {
                    vpn_fallback.get_or_insert_with(|| (name, v4.to_string()));
                }
            }
            _ => {}
        }
    }
    lan_fallback.or(vpn_fallback)
}

/// Connects to candidate addresses with IPv6->IPv4 fallback, bounded retries, TLS 1.3, and
/// Ferrash v2/v1 application handshake, returning either `(Device, is_v2, ConnectionDiagnostic)`
/// or `Err(ConnectionDiagnostic)` with exact stage + error code + OS error preserved.
#[allow(clippy::too_many_arguments)]
pub async fn connect_and_handshake_with_diagnostics(
    candidates_raw: &[String],
    port: u16,
    local: &LocalIdentity,
    is_manual: bool,
    device_id_hint: Option<String>,
    device_name_hint: Option<String>,
    expected_fingerprint: Option<String>,
    client_identity: Option<&TlsIdentity>,
    lang: AppLanguage,
) -> Result<(Device, bool, ConnectionDiagnostic), Box<ConnectionDiagnostic>> {
    let conn_id = format!("conn-{}", &Uuid::new_v4().to_string()[..8]);
    let started_at = Instant::now();
    let local_iface = detect_local_interface_info();

    let mut tech = TechnicalDiagnosticDetails {
        destination_port: Some(port),
        local_interface: local_iface.as_ref().map(|(n, _)| n.clone()),
        local_ip: local_iface.as_ref().map(|(_, ip)| ip.clone()),
        ..Default::default()
    };

    // Stage 1: Address Resolution & Candidate Ordering
    let candidates = match parse_and_order_candidates(candidates_raw, port) {
        Ok(list) => list,
        Err((code, detail)) => {
            tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
            log_conn_event(&conn_id, device_id_hint.as_deref(), code.stage(), None, port, tech.elapsed_ms, false, code);
            return Err(Box::new(ConnectionDiagnostic::from_code(
                lang,
                conn_id,
                device_id_hint,
                device_name_hint,
                code,
                tech,
                detail,
            )));
        }
    };

    // Stage 2: TCP Connection across ordered candidates (IPv6 failure automatically falls back to IPv4)
    let mut connected_tcp: Option<(TcpStream, ResolvedCandidate)> = None;
    let mut last_tcp_err: Option<(DiagnosticErrorCode, String, ResolvedCandidate)> = None;

    for cand in &candidates {
        tech.attempted_candidates
            .push(format!("{} ({})", cand.raw, cand.address_family));
        tech.destination_ip = Some(cand.raw.clone());
        tech.address_family = Some(cand.address_family.to_string());

        let mut attempt: u8 = 0;
        loop {
            let attempt_start = Instant::now();
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(cand.socket_addr)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    log_conn_event(
                        &conn_id,
                        device_id_hint.as_deref(),
                        DiagnosticStage::TcpConnection,
                        Some(&cand.raw),
                        port,
                        attempt_start.elapsed().as_millis() as u64,
                        true,
                        DiagnosticErrorCode::Ok,
                    );
                    connected_tcp = Some((stream, cand.clone()));
                    break;
                }
                Ok(Err(err)) => {
                    let code = classify_tcp_io_error(&err);
                    let elapsed = attempt_start.elapsed().as_millis() as u64;
                    log_conn_event(
                        &conn_id,
                        device_id_hint.as_deref(),
                        DiagnosticStage::TcpConnection,
                        Some(&cand.raw),
                        port,
                        elapsed,
                        false,
                        code,
                    );
                    let detail = format!("TCP connect to {} failed: {err}", cand.socket_addr);
                    // Only retry in-place if there is a single candidate and error allows bounded backoff.
                    if candidates.len() == 1 && attempt < MAX_TRANSIENT_RETRIES {
                        if let Some(delay) = code.auto_retry_backoff() {
                            attempt += 1;
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                    }
                    last_tcp_err = Some((code, detail, cand.clone()));
                    break;
                }
                Err(_) => {
                    let code = DiagnosticErrorCode::TcpTimeout;
                    let elapsed = attempt_start.elapsed().as_millis() as u64;
                    log_conn_event(
                        &conn_id,
                        device_id_hint.as_deref(),
                        DiagnosticStage::TcpConnection,
                        Some(&cand.raw),
                        port,
                        elapsed,
                        false,
                        code,
                    );
                    let detail = format!(
                        "TCP connect to {} timed out after {}ms.",
                        cand.socket_addr,
                        CONNECT_TIMEOUT.as_millis()
                    );
                    if candidates.len() == 1 && attempt < MAX_TRANSIENT_RETRIES {
                        if let Some(delay) = code.auto_retry_backoff() {
                            attempt += 1;
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                    }
                    last_tcp_err = Some((code, detail, cand.clone()));
                    break;
                }
            }
        }

        if connected_tcp.is_some() {
            break;
        }
    }

    let (tcp_stream, active_cand) = match connected_tcp {
        Some(pair) => pair,
        None => {
            let (code, detail, failed_cand) = last_tcp_err.unwrap_or_else(|| {
                (
                    DiagnosticErrorCode::TcpSocketError,
                    "No reachable candidate address succeeded.".to_string(),
                    candidates[0].clone(),
                )
            });
            tech.destination_ip = Some(failed_cand.raw);
            tech.address_family = Some(failed_cand.address_family.to_string());
            tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
            return Err(Box::new(ConnectionDiagnostic::from_code(
                lang,
                conn_id,
                device_id_hint,
                device_name_hint,
                code,
                tech,
                detail,
            )));
        }
    };

    // Stage 3: TLS 1.3 Handshake (TCP is ALREADY established — never classify failures here as TCP!)
    let (connector, captured_fp) = match build_tls_connector_with_alpn(
        expected_fingerprint,
        client_identity,
        &[ALPN_V2, ALPN_V1],
    ) {
        Ok(c) => c,
        Err(err) => {
            tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
            log_conn_event(
                &conn_id,
                device_id_hint.as_deref(),
                DiagnosticStage::TlsHandshake,
                Some(&active_cand.raw),
                port,
                tech.elapsed_ms,
                false,
                DiagnosticErrorCode::TlsUnsupportedConfig,
            );
            return Err(Box::new(ConnectionDiagnostic::from_code(
                lang,
                conn_id,
                device_id_hint,
                device_name_hint,
                DiagnosticErrorCode::TlsUnsupportedConfig,
                tech,
                err,
            )));
        }
    };

    let server_name = match ferrash_server_name() {
        Ok(sn) => sn,
        Err(err) => {
            tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
            return Err(Box::new(ConnectionDiagnostic::from_code(
                lang,
                conn_id,
                device_id_hint,
                device_name_hint,
                DiagnosticErrorCode::TlsUnsupportedConfig,
                tech,
                err,
            )));
        }
    };

    let tls_start = Instant::now();
    let mut tls = match timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp_stream)).await {
        Ok(Ok(stream)) => {
            log_conn_event(
                &conn_id,
                device_id_hint.as_deref(),
                DiagnosticStage::TlsHandshake,
                Some(&active_cand.raw),
                port,
                tls_start.elapsed().as_millis() as u64,
                true,
                DiagnosticErrorCode::Ok,
            );
            stream
        }
        Ok(Err(err)) => {
            let code = classify_tls_error(&err);
            tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
            log_conn_event(
                &conn_id,
                device_id_hint.as_deref(),
                DiagnosticStage::TlsHandshake,
                Some(&active_cand.raw),
                port,
                tls_start.elapsed().as_millis() as u64,
                false,
                code,
            );
            return Err(Box::new(ConnectionDiagnostic::from_code(
                lang,
                conn_id,
                device_id_hint,
                device_name_hint,
                code,
                tech,
                format!("TLS 1.3 handshake failed with {}: {err}", active_cand.socket_addr),
            )));
        }
        Err(_) => {
            tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
            log_conn_event(
                &conn_id,
                device_id_hint.as_deref(),
                DiagnosticStage::TlsHandshake,
                Some(&active_cand.raw),
                port,
                tls_start.elapsed().as_millis() as u64,
                false,
                DiagnosticErrorCode::TlsTimeout,
            );
            return Err(Box::new(ConnectionDiagnostic::from_code(
                lang,
                conn_id,
                device_id_hint,
                device_name_hint,
                DiagnosticErrorCode::TlsTimeout,
                tech,
                format!(
                    "TLS 1.3 handshake with {} timed out after {}ms.",
                    active_cand.socket_addr,
                    HANDSHAKE_TIMEOUT.as_millis()
                ),
            )));
        }
    };

    // Stage 4: Application Handshake (ALPN v2 or v1)
    let hs_start = Instant::now();
    let is_v2 = tls.get_ref().1.alpn_protocol() == Some(ALPN_V2);
    let device_res: Result<Device, (DiagnosticErrorCode, String)> = if is_v2 {
        let hello = SessionHello {
            protocol_minor: PROTOCOL_V2_MINOR,
            device_id: local.device_id.clone(),
            device_name: local.device_name.clone(),
            device_type: local.device_type,
            listen_port: local.listen_port,
            client_nonce: generate_csprng_hex_256(),
            min_chunk_bytes: MIN_CHUNK_BYTES as u32,
            preferred_chunk_bytes: DEFAULT_CHUNK_BYTES as u32,
            max_chunk_bytes: MAX_CHUNK_BYTES as u32,
            capabilities: V2_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
        };

        let send_res = timeout(
            HANDSHAKE_TIMEOUT,
            write_v2_json(&mut tls, MsgType::SessionHello, 0, 0, 1, &hello),
        )
        .await;
        match send_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let code = classify_ferrash_error(&e);
                return Err(Box::new(finish_hs_err(
                    lang,
                    conn_id,
                    device_id_hint,
                    device_name_hint,
                    &active_cand,
                    port,
                    started_at,
                    hs_start,
                    tech,
                    code,
                    e.to_string(),
                )));
            }
            Err(_) => {
                return Err(Box::new(finish_hs_err(
                    lang,
                    conn_id,
                    device_id_hint,
                    device_name_hint,
                    &active_cand,
                    port,
                    started_at,
                    hs_start,
                    tech,
                    DiagnosticErrorCode::HsTimeout,
                    "Timed out sending v2 SESSION_HELLO.".to_string(),
                )));
            }
        }

        let mut buf = vec![0u8; 16 * 1024];
        let ack_frame = match timeout(
            HANDSHAKE_TIMEOUT,
            read_v2_frame_into(&mut tls, &mut buf, DEFAULT_CHUNK_BYTES),
        )
        .await
        {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => {
                let code = classify_ferrash_error(&e);
                return Err(Box::new(finish_hs_err(
                    lang,
                    conn_id,
                    device_id_hint,
                    device_name_hint,
                    &active_cand,
                    port,
                    started_at,
                    hs_start,
                    tech,
                    code,
                    e.to_string(),
                )));
            }
            Err(_) => {
                return Err(Box::new(finish_hs_err(
                    lang,
                    conn_id,
                    device_id_hint,
                    device_name_hint,
                    &active_cand,
                    port,
                    started_at,
                    hs_start,
                    tech,
                    DiagnosticErrorCode::HsTimeout,
                    "Timed out waiting for v2 SESSION_ACK.".to_string(),
                )));
            }
        };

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
                if !ack.accepted {
                    let reason = ack
                        .reason
                        .unwrap_or_else(|| "Remote peer rejected v2 session.".to_string());
                    let lower = reason.to_ascii_lowercase();
                    let code = if lower.contains("version") || lower.contains("compatible") {
                        DiagnosticErrorCode::HsInvalidProtocolVersion
                    } else if lower.contains("trust") || lower.contains("auth") {
                        DiagnosticErrorCode::HsAuthOrTrustFailed
                    } else {
                        DiagnosticErrorCode::HsInvalidMessage
                    };
                    Err((code, reason))
                } else if ack.device_id == local.device_id {
                    Err((
                        DiagnosticErrorCode::HsAuthOrTrustFailed,
                        "This address belongs to your own computer.".to_string(),
                    ))
                } else {
                    match (
                        validate_device_id(&ack.device_id),
                        sanitize_device_name(&ack.device_name),
                    ) {
                        (Ok(safe_id), Ok(safe_name)) => {
                            let ver = format!("2.{}", ack.protocol_minor);
                            tech.protocol_version = Some(ver.clone());
                            Ok(Device {
                                id: safe_id,
                                name: safe_name,
                                device_type: ack.device_type,
                                ip_address: active_cand.raw.clone(),
                                candidate_ips: candidates.iter().map(|c| c.raw.clone()).collect(),
                                port,
                                protocol_version: ver,
                                status: crate::models::device::ConnectionStatus::Connected,
                                is_manual,
                                mdns_fullname: None,
                                last_error: None,
                                cert_fingerprint: captured_fp.get(),
                                receive_ready: true,
                            })
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            Err((DiagnosticErrorCode::HsInvalidMessage, e.to_string()))
                        }
                    }
                }
            }
            V2FrameBody::Error(e) => {
                let code = ErrorCode::from_u16(e.error_code)
                    .map(|ec| classify_ferrash_error(&FerrashError::new(ec, e.message.clone())))
                    .unwrap_or(DiagnosticErrorCode::HsUnexpectedMessage);
                Err((code, e.message))
            }
            _ => Err((
                DiagnosticErrorCode::HsUnexpectedMessage,
                "Unexpected v2 handshake response frame.".to_string(),
            )),
        }
    } else {
        // Legacy Protocol v1 Hello -> HelloAck
        let hello = ProtocolMessage::Hello {
            device_id: local.device_id.clone(),
            device_name: local.device_name.clone(),
            device_type: local.device_type,
            protocol_version: crate::config::PROTOCOL_VERSION.to_string(),
            listen_port: local.listen_port,
            cert_fingerprint: Some(local.cert_fingerprint.clone()),
            capabilities: STAGE3_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
        };

        match timeout(HANDSHAKE_TIMEOUT, write_frame(&mut tls, &hello)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let code = classify_protocol_v1_error(&e);
                return Err(Box::new(finish_hs_err(
                    lang,
                    conn_id,
                    device_id_hint,
                    device_name_hint,
                    &active_cand,
                    port,
                    started_at,
                    hs_start,
                    tech,
                    code,
                    e.to_string(),
                )));
            }
            Err(_) => {
                return Err(Box::new(finish_hs_err(
                    lang,
                    conn_id,
                    device_id_hint,
                    device_name_hint,
                    &active_cand,
                    port,
                    started_at,
                    hs_start,
                    tech,
                    DiagnosticErrorCode::HsTimeout,
                    "Timed out sending v1 Hello.".to_string(),
                )));
            }
        }

        let reply = match timeout(HANDSHAKE_TIMEOUT, read_frame(&mut tls)).await {
            Ok(Ok(m)) => m,
            Ok(Err(e)) => {
                let code = classify_protocol_v1_error(&e);
                return Err(Box::new(finish_hs_err(
                    lang,
                    conn_id,
                    device_id_hint,
                    device_name_hint,
                    &active_cand,
                    port,
                    started_at,
                    hs_start,
                    tech,
                    code,
                    e.to_string(),
                )));
            }
            Err(_) => {
                return Err(Box::new(finish_hs_err(
                    lang,
                    conn_id,
                    device_id_hint,
                    device_name_hint,
                    &active_cand,
                    port,
                    started_at,
                    hs_start,
                    tech,
                    DiagnosticErrorCode::HsTimeout,
                    "Timed out waiting for v1 HelloAck.".to_string(),
                )));
            }
        };

        graceful_tls_shutdown(&mut tls).await;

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
                    let msg = reason.unwrap_or_else(|| "Remote peer rejected handshake.".to_string());
                    let code = if msg.to_ascii_lowercase().contains("compatible")
                        || msg.to_ascii_lowercase().contains("version")
                    {
                        DiagnosticErrorCode::HsInvalidProtocolVersion
                    } else {
                        DiagnosticErrorCode::HsAuthOrTrustFailed
                    };
                    Err((code, msg))
                } else if !is_compatible_protocol(&protocol_version) {
                    Err((
                        DiagnosticErrorCode::HsInvalidProtocolVersion,
                        format!("Incompatible protocol version '{protocol_version}'."),
                    ))
                } else if device_id == local.device_id {
                    Err((
                        DiagnosticErrorCode::HsAuthOrTrustFailed,
                        "This address belongs to your own computer.".to_string(),
                    ))
                } else {
                    match (
                        validate_device_id(&device_id),
                        sanitize_device_name(&device_name),
                    ) {
                        (Ok(safe_id), Ok(safe_name)) => {
                            tech.protocol_version = Some(protocol_version.clone());
                            Ok(Device {
                                id: safe_id,
                                name: safe_name,
                                device_type,
                                ip_address: active_cand.raw.clone(),
                                candidate_ips: candidates.iter().map(|c| c.raw.clone()).collect(),
                                port,
                                protocol_version,
                                status: crate::models::device::ConnectionStatus::Connected,
                                is_manual,
                                mdns_fullname: None,
                                last_error: None,
                                cert_fingerprint: captured_fp.get().or(cert_fingerprint),
                                receive_ready: true,
                            })
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            Err((DiagnosticErrorCode::HsInvalidMessage, e.to_string()))
                        }
                    }
                }
            }
            ProtocolMessage::Error { message, .. } => {
                Err((DiagnosticErrorCode::HsUnexpectedMessage, message))
            }
            _ => Err((
                DiagnosticErrorCode::HsUnexpectedMessage,
                "Unexpected v1 handshake response.".to_string(),
            )),
        }
    };

    match device_res {
        Ok(device) => {
            tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
            log_conn_event(
                &conn_id,
                Some(&device.id),
                DiagnosticStage::Ready,
                Some(&active_cand.raw),
                port,
                tech.elapsed_ms,
                true,
                DiagnosticErrorCode::Ok,
            );
            let diag = ConnectionDiagnostic::from_code(
                lang,
                conn_id,
                Some(device.id.clone()),
                Some(device.name.clone()),
                DiagnosticErrorCode::Ok,
                tech,
                "",
            );
            Ok((device, is_v2, diag))
        }
        Err((code, detail)) => Err(Box::new(finish_hs_err(
            lang,
            conn_id,
            device_id_hint,
            device_name_hint,
            &active_cand,
            port,
            started_at,
            hs_start,
            tech,
            code,
            detail,
        ))),
    }
}

/// Safe, read-only `Run Diagnostics` probe checking:
/// 1. Local network interface availability
/// 2. Destination address validity & candidate selection
/// 3. Destination TCP port reachability (with IPv6->IPv4 fallback)
/// 4. TLS 1.3 & Ferrash handshake readiness (preserving full certificate verification!)
#[allow(clippy::too_many_arguments)]
pub async fn run_read_only_diagnostics(
    candidates_raw: &[String],
    port: u16,
    device_id_hint: Option<String>,
    device_name_hint: Option<String>,
    advertised_ready: Option<bool>,
    expected_fingerprint: Option<String>,
    local: &LocalIdentity,
    client_identity: Option<&TlsIdentity>,
    lang: AppLanguage,
) -> ConnectionDiagnostic {
    let conn_id = format!("diag-{}", &Uuid::new_v4().to_string()[..8]);
    let started_at = Instant::now();
    let mut checks = Vec::new();
    let id_lang = lang == AppLanguage::Indonesian;

    // Check 1: Local interface availability
    let local_iface = detect_local_interface_info();
    let mut tech = TechnicalDiagnosticDetails {
        destination_port: Some(port),
        local_interface: local_iface.as_ref().map(|(n, _)| n.clone()),
        local_ip: local_iface.as_ref().map(|(_, ip)| ip.clone()),
        ..Default::default()
    };
    if let Some((iface, ip)) = &local_iface {
        checks.push(DiagnosticCheckItem {
            stage: DiagnosticStage::Discovery,
            label: if id_lang {
                "Antarmuka jaringan lokal"
            } else {
                "Local network interface"
            }
            .to_string(),
            passed: true,
            detail: format!("{iface} ({ip})"),
            error_code: DiagnosticErrorCode::Ok,
        });
    } else {
        checks.push(DiagnosticCheckItem {
            stage: DiagnosticStage::Discovery,
            label: if id_lang {
                "Antarmuka jaringan lokal"
            } else {
                "Local network interface"
            }
            .to_string(),
            passed: false,
            detail: if id_lang {
                "Tidak ada antarmuka Wi-Fi/LAN aktif."
            } else {
                "No active Wi-Fi/LAN interface detected."
            }
            .to_string(),
            error_code: DiagnosticErrorCode::TcpNetUnreachable,
        });
    }

    // Check 2: Destination address resolution
    if candidates_raw.is_empty() {
        checks.push(DiagnosticCheckItem {
            stage: DiagnosticStage::Discovery,
            label: if id_lang { "Penemuan perangkat" } else { "Device discovery" }.to_string(),
            passed: false,
            detail: if id_lang {
                "Perangkat belum ditemukan di jaringan lokal."
            } else {
                "Target device has not been discovered on the local network."
            }
            .to_string(),
            error_code: DiagnosticErrorCode::DiscNotFound,
        });
        tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
        let mut diag = ConnectionDiagnostic::from_code(
            lang,
            conn_id,
            device_id_hint,
            device_name_hint,
            DiagnosticErrorCode::DiscNotFound,
            tech,
            "No target device or IP address available to probe.",
        );
        diag.checks = checks;
        return diag;
    }

    let ordered = match parse_and_order_candidates(candidates_raw, port) {
        Ok(cands) => {
            let summary = cands
                .iter()
                .map(|c| format!("{} ({})", c.raw, c.address_family))
                .collect::<Vec<_>>()
                .join(", ");
            checks.push(DiagnosticCheckItem {
                stage: DiagnosticStage::AddressResolution,
                label: if id_lang {
                    "Validasi alamat tujuan"
                } else {
                    "Destination address validation"
                }
                .to_string(),
                passed: true,
                detail: summary,
                error_code: DiagnosticErrorCode::Ok,
            });
            cands
        }
        Err((code, detail)) => {
            checks.push(DiagnosticCheckItem {
                stage: DiagnosticStage::AddressResolution,
                label: if id_lang {
                    "Validasi alamat tujuan"
                } else {
                    "Destination address validation"
                }
                .to_string(),
                passed: false,
                detail: detail.clone(),
                error_code: code,
            });
            tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
            let mut diag = ConnectionDiagnostic::from_code(
                lang,
                conn_id,
                device_id_hint,
                device_name_hint,
                code,
                tech,
                detail,
            );
            diag.checks = checks;
            return diag;
        }
    };

    // Check 3 & 4: Full read-only TCP -> TLS -> Handshake probe (no transfer initiated!)
    let cand_strings: Vec<String> = ordered.iter().map(|c| c.raw.clone()).collect();
    match connect_and_handshake_with_diagnostics(
        &cand_strings,
        port,
        local,
        true,
        device_id_hint.clone(),
        device_name_hint.clone(),
        expected_fingerprint,
        client_identity,
        lang,
    )
    .await
    {
        Ok((dev, is_v2, mut diag)) => {
            checks.push(DiagnosticCheckItem {
                stage: DiagnosticStage::TcpConnection,
                label: if id_lang { "Keterjangkauan port TCP" } else { "TCP port reachability" }
                    .to_string(),
                passed: true,
                detail: format!("{}:{}", dev.ip_address, dev.port),
                error_code: DiagnosticErrorCode::Ok,
            });
            checks.push(DiagnosticCheckItem {
                stage: DiagnosticStage::TlsHandshake,
                label: if id_lang { "Keamanan TLS 1.3" } else { "TLS 1.3 security handshake" }
                    .to_string(),
                passed: true,
                detail: if id_lang {
                    "Sertifikat peer terverifikasi."
                } else {
                    "Peer certificate verified."
                }
                .to_string(),
                error_code: DiagnosticErrorCode::Ok,
            });
            checks.push(DiagnosticCheckItem {
                stage: DiagnosticStage::ApplicationHandshake,
                label: if id_lang { "Handshake aplikasi Ferrash" } else { "Ferrash handshake" }
                    .to_string(),
                passed: true,
                detail: format!(
                    "{} ({})",
                    dev.name,
                    if is_v2 { "v2" } else { "v1" }
                ),
                error_code: DiagnosticErrorCode::Ok,
            });

            if advertised_ready == Some(false) {
                checks.push(DiagnosticCheckItem {
                    stage: DiagnosticStage::TransferInitialization,
                    label: if id_lang { "Kesiapan penerima" } else { "Receiver readiness" }
                        .to_string(),
                    passed: false,
                    detail: if id_lang {
                        "Perangkat tujuan sedang menjeda penerimaan file."
                    } else {
                        "Receiver is currently paused."
                    }
                    .to_string(),
                    error_code: DiagnosticErrorCode::TxReceiverNotReady,
                });
                let mut paused_diag = ConnectionDiagnostic::from_code(
                    lang,
                    diag.connection_id,
                    Some(dev.id),
                    Some(dev.name),
                    DiagnosticErrorCode::TxReceiverNotReady,
                    diag.technical,
                    "Peer advertised ready=0 in discovery metadata.",
                );
                paused_diag.checks = checks;
                return paused_diag;
            }

            checks.push(DiagnosticCheckItem {
                stage: DiagnosticStage::TransferInitialization,
                label: if id_lang { "Kesiapan penerima" } else { "Receiver readiness" }.to_string(),
                passed: true,
                detail: if id_lang { "Siap menerima file" } else { "Ready to receive" }.to_string(),
                error_code: DiagnosticErrorCode::Ok,
            });
            diag.checks = checks;
            diag
        }
        Err(mut err_diag) => {
            let failed_idx = err_diag.stage.step_index();
            if failed_idx > DiagnosticStage::TcpConnection.step_index() {
                checks.push(DiagnosticCheckItem {
                    stage: DiagnosticStage::TcpConnection,
                    label: if id_lang { "Keterjangkauan port TCP" } else { "TCP port reachability" }
                        .to_string(),
                    passed: true,
                    detail: format!(
                        "{}:{}",
                        err_diag.technical.destination_ip.as_deref().unwrap_or("-"),
                        port
                    ),
                    error_code: DiagnosticErrorCode::Ok,
                });
            }
            if failed_idx > DiagnosticStage::TlsHandshake.step_index() {
                checks.push(DiagnosticCheckItem {
                    stage: DiagnosticStage::TlsHandshake,
                    label: if id_lang { "Keamanan TLS 1.3" } else { "TLS 1.3 security handshake" }
                        .to_string(),
                    passed: true,
                    detail: if id_lang { "Terverifikasi" } else { "Verified" }.to_string(),
                    error_code: DiagnosticErrorCode::Ok,
                });
            }
            checks.push(DiagnosticCheckItem {
                stage: err_diag.stage,
                label: err_diag.title.clone(),
                passed: false,
                detail: err_diag.description.clone(),
                error_code: err_diag.error_code,
            });
            err_diag.checks = checks;
            *err_diag
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_hs_err(
    lang: AppLanguage,
    conn_id: String,
    device_id_hint: Option<String>,
    device_name_hint: Option<String>,
    cand: &ResolvedCandidate,
    port: u16,
    started_at: Instant,
    hs_start: Instant,
    mut tech: TechnicalDiagnosticDetails,
    code: DiagnosticErrorCode,
    detail: String,
) -> ConnectionDiagnostic {
    tech.elapsed_ms = started_at.elapsed().as_millis() as u64;
    log_conn_event(
        &conn_id,
        device_id_hint.as_deref(),
        code.stage(),
        Some(&cand.raw),
        port,
        hs_start.elapsed().as_millis() as u64,
        false,
        code,
    );
    ConnectionDiagnostic::from_code(lang, conn_id, device_id_hint, device_name_hint, code, tech, detail)
}

fn classify_protocol_v1_error(err: &ProtocolError) -> DiagnosticErrorCode {
    match err {
        ProtocolError::UnsupportedVersion { .. } => DiagnosticErrorCode::HsInvalidProtocolVersion,
        ProtocolError::Json(_)
        | ProtocolError::InvalidField { .. }
        | ProtocolError::MessageTooLarge { .. }
        | ProtocolError::UnknownFrameTag(_)
        | ProtocolError::EmptyMessage => DiagnosticErrorCode::HsInvalidMessage,
        ProtocolError::Io(io_err) => {
            if io_err.kind() == ErrorKind::TimedOut {
                DiagnosticErrorCode::HsTimeout
            } else {
                DiagnosticErrorCode::HsPeerClosed
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn log_conn_event(
    connection_id: &str,
    device_id: Option<&str>,
    stage: DiagnosticStage,
    ip: Option<&str>,
    port: u16,
    elapsed_ms: u64,
    success: bool,
    code: DiagnosticErrorCode,
) {
    log_security_or_net(
        "ConnDiag",
        if success { "stage_ok" } else { "stage_failed" },
        &[
            ("conn_id", connection_id),
            ("device_id", device_id.unwrap_or("unknown")),
            ("stage", stage.as_code()),
            ("ip", ip.unwrap_or("-")),
            ("port", &port.to_string()),
            ("elapsed_ms", &elapsed_ms.to_string()),
            ("ok", if success { "true" } else { "false" }),
            ("code", code.as_str()),
        ],
    );
}

fn sanitize_technical_detail(raw: &str) -> String {
    let trimmed = raw.trim();
    // Never include PEM blocks or long hex secrets in diagnostics.
    if trimmed.contains("BEGIN PRIVATE KEY") || trimmed.contains("BEGIN CERTIFICATE") {
        return "<REDACTED_CRYPTO_MATERIAL>".to_string();
    }
    trimmed.chars().take(280).collect()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Localized (Indonesian / English) user-facing title, explanation, and actionable recovery step
/// keyed strictly by `DiagnosticErrorCode`.
pub fn localized_copy(
    lang: AppLanguage,
    code: DiagnosticErrorCode,
) -> (&'static str, &'static str, &'static str) {
    let id = lang == AppLanguage::Indonesian;
    match code {
        DiagnosticErrorCode::Ok => {
            if id {
                ("Koneksi siap", "Perangkat tujuan terjangkau dan terverifikasi aman.", "Anda dapat langsung mengirim file.")
            } else {
                ("Connection ready", "The target device is reachable and securely verified.", "You can start sending files now.")
            }
        }
        // A. Discovery
        DiagnosticErrorCode::DiscNotFound => {
            if id {
                ("Perangkat belum ditemukan", "Perangkat tujuan tidak terdeteksi melalui penemuan jaringan lokal (mDNS).", "Pastikan Ferrash terbuka di perangkat tujuan pada Wi-Fi yang sama, atau gunakan Sambungkan manual.")
            } else {
                ("Device not found", "The target device was not discovered on the local network (mDNS).", "Open Ferrash on the other device on the same Wi-Fi, or use Connect manually.")
            }
        }
        DiagnosticErrorCode::DiscTimeout => {
            if id {
                ("Pencarian perangkat habis waktu", "Pemindaian mDNS tidak menerima balasan dari perangkat tujuan tepat waktu.", "Segarkan daftar perangkat atau masukkan alamat IP secara manual.")
            } else {
                ("Discovery timed out", "Local mDNS discovery did not receive a reply in time.", "Refresh nearby devices or connect manually by IP address.")
            }
        }
        DiagnosticErrorCode::DiscInvalidRecord => {
            if id {
                ("Data penemuan tidak valid", "Perangkat mengirimkan metadata penemuan yang tidak lengkap atau tidak sesuai.", "Perbarui Ferrash di kedua perangkat atau sambungkan secara manual.")
            } else {
                ("Invalid discovery record", "The peer advertised incomplete or malformed discovery metadata.", "Update Ferrash on both devices or connect manually.")
            }
        }
        DiagnosticErrorCode::DiscDeviceUnavailable => {
            if id {
                ("Perangkat tidak tersedia", "Perangkat terdeteksi tetapi sedang menjeda penerimaan atau baru keluar dari jaringan.", "Aktifkan kembali penerimaan file pada perangkat tujuan lalu coba lagi.")
            } else {
                ("Device unavailable", "The device was discovered but is currently paused or leaving the network.", "Resume receiving on the target device and try again.")
            }
        }
        DiagnosticErrorCode::DiscRegisterFailed => {
            if id {
                ("Gagal mendaftarkan layanan lokal", "Layanan mDNS gagal mengiklankan perangkat ini ke jaringan lokal.", "Periksa koneksi Wi-Fi Anda lalu muat ulang pencarian perangkat.")
            } else {
                ("Discovery registration failed", "Local mDNS failed to advertise this device on the network.", "Check your Wi-Fi connection and refresh discovery.")
            }
        }
        // B. Address Resolution
        DiagnosticErrorCode::AddrNoUsableIp => {
            if id {
                ("Tidak ada alamat IP yang dapat digunakan", "Perangkat tujuan tidak memiliki alamat IPv4 atau IPv6 lokal yang valid.", "Pastikan perangkat tujuan tersambung ke Wi-Fi, atau masukkan IP secara manual.")
            } else {
                ("No usable IP address", "The target device has no valid routable IPv4 or IPv6 address.", "Make sure the target device is connected to Wi-Fi, or enter its IP manually.")
            }
        }
        DiagnosticErrorCode::AddrIpv4Failed => {
            if id {
                ("Alamat IPv4 tidak valid", "Format alamat IPv4 tujuan tidak dapat diproses.", "Periksa kembali alamat IPv4 yang ditampilkan di layar perangkat tujuan.")
            } else {
                ("Invalid IPv4 address", "The destination IPv4 address could not be parsed or resolved.", "Verify the IPv4 address displayed on the target device.")
            }
        }
        DiagnosticErrorCode::AddrIpv6Failed => {
            if id {
                ("Alamat IPv6 tidak valid", "Format alamat IPv6 tujuan tidak dapat diproses atau tidak dapat dirutekan.", "Gunakan alamat IPv4 perangkat tujuan untuk koneksi yang lebih stabil.")
            } else {
                ("Invalid IPv6 address", "The destination IPv6 address could not be parsed or routed.", "Use the target device's IPv4 address instead.")
            }
        }
        DiagnosticErrorCode::AddrIpv6LinkLocalNoScope => {
            if id {
                ("IPv6 link-local tanpa identitas antarmuka", "Alamat fe80:: membutuhkan ID antarmuka jaringan agar dapat dihubungi.", "Gunakan alamat IPv4 perangkat tujuan (misalnya 192.168.x.x) atau segarkan penemuan.")
            } else {
                ("IPv6 link-local missing scope ID", "A fe80:: address cannot be dialed without a network interface scope identifier.", "Use the device's IPv4 address (e.g., 192.168.x.x) or refresh discovery.")
            }
        }
        DiagnosticErrorCode::AddrInvalidEndpoint => {
            if id {
                ("Alamat atau port tidak valid", "Port tujuan harus berada di rentang 1024–65535 dengan alamat IP yang sah.", "Periksa kembali IP dan port pada pengaturan perangkat tujuan.")
            } else {
                ("Invalid address or port", "The destination port must be between 1024 and 65535 with a valid IP.", "Check the IP address and port in the target device's Settings.")
            }
        }
        // C. TCP Connection
        DiagnosticErrorCode::TcpTimeout => {
            if id {
                ("Koneksi TCP habis waktu", "Tidak ada respons TCP dari perangkat tujuan. Paket mungkin diblokir firewall atau perangkat tertidur.", "Pastikan Ferrash terbuka di layar perangkat tujuan dan port diizinkan oleh Firewall.")
            } else {
                ("TCP connection timed out", "No TCP response arrived from the target device. A firewall or sleeping device may be dropping packets.", "Keep Ferrash open on the target device and allow its port through the firewall.")
            }
        }
        DiagnosticErrorCode::TcpRefused => {
            if id {
                ("Koneksi ditolak perangkat tujuan", "Perangkat tujuan terjangkau di jaringan, tetapi tidak ada Ferrash yang aktif mendengar di port tersebut.", "Buka Ferrash pada perangkat tujuan dan pastikan port yang digunakan sama.")
            } else {
                ("Connection refused", "The target device is reachable, but Ferrash is not listening on that port.", "Open Ferrash on the target device and verify both use the same port.")
            }
        }
        DiagnosticErrorCode::TcpNetUnreachable => {
            if id {
                ("Jaringan tidak terjangkau", "Tidak ada rute jaringan lokal dari perangkat ini menuju subnet tujuan.", "Pastikan Wi-Fi aktif dan tidak terisolasi oleh VPN atau mode jaringan berbeda.")
            } else {
                ("Network unreachable", "There is no local network route from this device to the destination subnet.", "Ensure Wi-Fi is connected and not isolated by a VPN or different network.")
            }
        }
        DiagnosticErrorCode::TcpHostUnreachable => {
            if id {
                ("Perangkat tujuan tidak terjangkau", "Router/jaringan lokal tidak dapat menemukan rute menuju alamat IP tujuan.", "Pastikan kedua perangkat berada di Wi-Fi yang sama dan fitur AP isolation router tidak aktif.")
            } else {
                ("Host unreachable", "The local network cannot route traffic to the target IP address.", "Confirm both devices share the same Wi-Fi network without client/AP isolation.")
            }
        }
        DiagnosticErrorCode::TcpReset => {
            if id {
                ("Koneksi diputus paksa (reset)", "Perangkat tujuan atau firewall memutus koneksi TCP secara tiba-tiba.", "Coba hubungkan ulang. Jika berulang, periksa firewall atau status aplikasi di perangkat tujuan.")
            } else {
                ("Connection reset", "The remote peer or a firewall forcibly reset the TCP connection.", "Try connecting again and verify Ferrash is still active on the target device.")
            }
        }
        DiagnosticErrorCode::TcpAborted => {
            if id {
                ("Koneksi lokal terputus", "Koneksi TCP dibatalkan oleh sistem lokal saat berpindah jaringan atau Wi-Fi terputus.", "Periksa kestabilan koneksi Wi-Fi lalu coba lagi.")
            } else {
                ("Connection aborted", "The local system aborted the TCP connection, often due to a Wi-Fi change.", "Check Wi-Fi stability and try again.")
            }
        }
        DiagnosticErrorCode::TcpPermissionDenied => {
            if id {
                ("Akses jaringan diblokir sistem", "Sistem operasi atau firewall memblokir pembuatan koneksi keluar ke alamat tujuan.", "Izinkan Ferrash mengakses jaringan lokal pada pengaturan Firewall Windows.")
            } else {
                ("Network access blocked", "The OS or firewall denied permission to open the TCP connection.", "Allow Ferrash local network access in Windows Firewall settings.")
            }
        }
        DiagnosticErrorCode::TcpSocketError => {
            if id {
                ("Gagal membuka soket jaringan", "Terjadi kesalahan soket jaringan tingkat sistem saat memulai koneksi TCP.", "Periksa status adaptor Wi-Fi Anda lalu coba lagi.")
            } else {
                ("Socket error", "An OS-level socket error occurred while opening the TCP connection.", "Check your Wi-Fi adapter status and try again.")
            }
        }
        // D. TLS Handshake
        DiagnosticErrorCode::TlsTimeout => {
            if id {
                ("Negosiasi keamanan TLS habis waktu", "Koneksi TCP berhasil tersambung, tetapi perangkat tujuan tidak menyelesaikan jabat tangan TLS 1.3.", "Pastikan perangkat tujuan menjalankan Ferrash dan tidak sedang membeku di latar belakang.")
            } else {
                ("TLS handshake timed out", "TCP connected, but the peer did not complete the TLS 1.3 security handshake in time.", "Ensure Ferrash is active on the target device and try again.")
            }
        }
        DiagnosticErrorCode::TlsCertValidationFailed => {
            if id {
                ("Validasi sertifikat TLS gagal", "Koneksi TCP berhasil, tetapi sertifikat keamanan perangkat tujuan tidak valid.", "Mulai ulang Ferrash pada perangkat tujuan atau pasangkan ulang perangkat.")
            } else {
                ("Certificate validation failed", "TCP connected, but the peer's TLS certificate failed validation.", "Restart Ferrash on the target device or re-pair the device.")
            }
        }
        DiagnosticErrorCode::TlsFingerprintMismatch => {
            if id {
                ("Identitas sertifikat tidak cocok", "Fingerprint TLS perangkat ini berbeda dari yang tersimpan di Perangkat Tepercaya.", "Jangan lanjutkan jika tidak yakin. Hapus perangkat lama di Pengaturan lalu pasangkan ulang lewat QR.")
            } else {
                ("Certificate fingerprint mismatch", "The peer's TLS certificate fingerprint does not match the pinned Trusted Device record.", "Do not proceed unless you reinstalled Ferrash on that device. Revoke trust in Settings and re-pair via QR.")
            }
        }
        DiagnosticErrorCode::TlsUnsupportedConfig => {
            if id {
                ("Konfigurasi TLS 1.3 tidak didukung", "Koneksi TCP berhasil, tetapi kedua perangkat gagal menyepakati parameter TLS 1.3.", "Perbarui Ferrash ke versi terbaru pada kedua perangkat.")
            } else {
                ("Unsupported TLS configuration", "TCP connected, but TLS 1.3 negotiation could not agree on security parameters.", "Update Ferrash to the latest version on both devices.")
            }
        }
        DiagnosticErrorCode::TlsPeerDisconnected => {
            if id {
                ("Terputus saat negosiasi TLS", "Koneksi TCP tersambung, tetapi perangkat tujuan menutup sambungan saat jabat tangan TLS 1.3.", "Buka kembali Ferrash di perangkat tujuan lalu coba lagi.")
            } else {
                ("Disconnected during TLS handshake", "TCP connected, but the remote peer closed the connection during TLS 1.3 negotiation.", "Bring Ferrash to the foreground on the target device and try again.")
            }
        }
        // E. Application Handshake
        DiagnosticErrorCode::HsInvalidProtocolVersion => {
            if id {
                ("Versi protokol tidak kompatibel", "TLS 1.3 berhasil, tetapi versi protokol Ferrash pada perangkat tujuan tidak cocok.", "Perbarui aplikasi Ferrash di Windows dan Android ke versi yang sama.")
            } else {
                ("Incompatible protocol version", "TLS 1.3 succeeded, but the peer runs an incompatible Ferrash protocol version.", "Update Ferrash on both Windows and Android to the latest version.")
            }
        }
        DiagnosticErrorCode::HsInvalidMessage => {
            if id {
                ("Pesan handshake tidak valid", "Perangkat tujuan mengirim respons yang tidak sesuai format protokol Ferrash.", "Pastikan port tersebut benar-benar digunakan oleh Ferrash, bukan aplikasi lain.")
            } else {
                ("Invalid handshake message", "The peer sent a malformed response that does not match Ferrash's protocol.", "Verify that Ferrash — not another service — is listening on that port.")
            }
        }
        DiagnosticErrorCode::HsUnexpectedMessage => {
            if id {
                ("Respons protokol tidak terduga", "Perangkat tujuan membalas dengan tipe pesan yang tidak sesuai tahap handshake.", "Coba sambungkan ulang atau perbarui aplikasi di kedua perangkat.")
            } else {
                ("Unexpected protocol message", "The peer replied with an unexpected message type during handshake.", "Reconnect or update Ferrash on both devices.")
            }
        }
        DiagnosticErrorCode::HsTimeout => {
            if id {
                ("Handshake aplikasi habis waktu", "Koneksi aman TLS 1.3 aktif, tetapi aplikasi tujuan tidak membalas pesan identitas.", "Pastikan Ferrash di perangkat tujuan tidak sedang sibuk atau terjeda.")
            } else {
                ("Handshake timed out", "TLS 1.3 connected, but the peer did not reply to the Ferrash identity handshake.", "Ensure Ferrash on the target device is responsive and try again.")
            }
        }
        DiagnosticErrorCode::HsPeerClosed => {
            if id {
                ("Koneksi ditutup oleh perangkat tujuan", "Perangkat tujuan menutup koneksi sebelum handshake selesai.", "Coba hubungkan ulang setelah memastikan Ferrash tetap terbuka.")
            } else {
                ("Peer closed connection", "The remote device closed the connection before the handshake completed.", "Keep Ferrash open on the target device and try again.")
            }
        }
        DiagnosticErrorCode::HsAuthOrTrustFailed => {
            if id {
                ("Autentikasi perangkat gagal", "Identitas perangkat ditolak atau kepercayaan telah dicabut.", "Pasangkan ulang perangkat melalui kode QR di Pengaturan.")
            } else {
                ("Authentication or trust failed", "Device authentication was rejected or trust was revoked.", "Re-pair the device using QR pairing in Settings.")
            }
        }
        // F. Transfer Initialization
        DiagnosticErrorCode::TxReceiverNotReady => {
            if id {
                ("Penerima sedang menjeda", "Perangkat tujuan terjangkau dan terhubung, tetapi penerimaan file sedang dijeda.", "Tekan 'Lanjutkan menerima' di perangkat tujuan lalu kirim ulang.")
            } else {
                ("Receiver not ready", "The target device is reachable, but receiving is currently paused.", "Resume receiving on the target device and send again.")
            }
        }
        DiagnosticErrorCode::TxRejected => {
            if id {
                ("Transfer ditolak penerima", "Pengguna di perangkat tujuan menolak permintaan transfer file ini.", "Konfirmasi dengan penerima sebelum mengirim ulang.")
            } else {
                ("Transfer rejected", "The user on the target device declined this transfer request.", "Check with the recipient before sending again.")
            }
        }
        DiagnosticErrorCode::TxDestinationUnavailable => {
            if id {
                ("Tujuan sedang tidak dapat menerima", "Penerima sedang mencapai batas transfer aktif atau folder tujuan tidak tersedia.", "Tunggu transfer lain selesai atau periksa folder simpan di perangkat tujuan.")
            } else {
                ("Destination unavailable", "The receiver reached its transfer limit or its storage destination is unavailable.", "Wait for active transfers to finish or check the receive folder on the target device.")
            }
        }
        DiagnosticErrorCode::TxInsufficientStorage => {
            if id {
                ("Ruang penyimpanan tidak cukup", "Perangkat tujuan melaporkan ruang kosong tidak cukup untuk menyimpan file ini.", "Kosongkan ruang penyimpanan di perangkat tujuan lalu kirim ulang.")
            } else {
                ("Insufficient storage", "The target device does not have enough free storage space for these files.", "Free up storage space on the target device and try again.")
            }
        }
        DiagnosticErrorCode::TxFilePermissionFailed => {
            if id {
                ("Gagal mengakses file atau penyimpanan", "Akses baca file sumber atau tulis folder penyimpanan tujuan ditolak.", "Periksa izin folder penyimpanan di Pengaturan lalu pilih ulang file.")
            } else {
                ("File permission failure", "Reading the source file or writing to the destination folder was denied.", "Check storage permissions in Settings and re-select the files.")
            }
        }
        DiagnosticErrorCode::TransferInterrupted => {
            if id {
                ("Transfer terputus", "Koneksi terputus saat file sedang dikirim. Progres yang sudah terverifikasi disimpan.", "Tekan 'Lanjutkan' untuk meneruskan dari bagian terakhir tanpa mengirim ulang dari awal.")
            } else {
                ("Transfer interrupted", "The connection dropped mid-transfer. Verified progress has been saved.", "Select 'Resume' to continue from the last verified offset without restarting.")
            }
        }
        DiagnosticErrorCode::ResumeUnavailable => {
            if id {
                ("Lanjutkan tidak tersedia", "Perangkat tujuan tidak memiliki sesi resume yang cocok atau tidak mendukung protokol resume v2.", "Gunakan 'Ulangi dari awal' untuk mengirim file dari awal.")
            } else {
                ("Resume unavailable", "The receiver has no matching resume session or does not support v2 resume.", "Choose 'Retry from beginning' to send the file from the start.")
            }
        }
        DiagnosticErrorCode::ResumeSourceChanged => {
            if id {
                ("File sumber telah berubah", "Ukuran atau isi file sumber berbeda dari saat transfer pertama dimulai.", "Gunakan 'Ulangi dari awal' untuk mengirim versi file terbaru secara utuh.")
            } else {
                ("Source file changed", "The source file size or contents changed since the transfer started.", "Choose 'Retry from beginning' to send the current version of the file.")
            }
        }
        DiagnosticErrorCode::ResumePartialMissing => {
            if id {
                ("File parsial tidak ditemukan", "File sementara (.part) di perangkat penerima sudah dihapus atau dipindahkan.", "Gunakan 'Ulangi dari awal' untuk mengirim file secara lengkap.")
            } else {
                ("Partial file missing", "The temporary partial file (.part) on the receiver is missing.", "Choose 'Retry from beginning' to send the complete file.")
            }
        }
        DiagnosticErrorCode::ResumePartialCorrupted => {
            if id {
                ("File parsial tidak valid atau rusak", "Verifikasi SHA-256 bagian awal file sementara tidak cocok dengan file sumber.", "File sementara yang rusak telah ditolak. Gunakan 'Ulangi dari awal'.")
            } else {
                ("Partial file corrupted", "SHA-256 verification of the partial file prefix did not match the source file.", "The corrupted partial data was rejected. Choose 'Retry from beginning'.")
            }
        }
        DiagnosticErrorCode::ResumeInvalidOffset => {
            if id {
                ("Offset resume tidak valid", "Posisi lanjut yang dilaporkan perangkat penerima tidak sesuai ukuran file.", "Gunakan 'Ulangi dari awal' untuk memulai transfer bersih.")
            } else {
                ("Invalid resume offset", "The reported resume offset is outside the valid range for this file.", "Choose 'Retry from beginning' to start a clean transfer.")
            }
        }
        DiagnosticErrorCode::ResumeExpired => {
            if id {
                ("Sesi transfer kedaluwarsa", "Batas waktu penyimpanan file sementara (24 jam) telah habis dan dibersihkan otomatis.", "Gunakan 'Ulangi dari awal' untuk mengirim file kembali.")
            } else {
                ("Transfer expired", "The 24-hour retention window for partial data expired and was cleaned up.", "Choose 'Retry from beginning' to send the file again.")
            }
        }
    }
}
