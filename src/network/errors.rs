//! Structured error taxonomy (`E1001..E5007`) and non-sensitive structured observability
//! logging for Ferrash Protocol v2.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Normative numeric error codes synchronized between Windows (Rust) and Android (Kotlin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum ErrorCode {
    // 1xxx — Transport (local)
    ConnRefused = 1001,
    ConnTimeout = 1002,
    HostUnreachable = 1003,

    // 2xxx — Security & Authentication
    TlsHandshakeFailed = 2001,
    FingerprintMismatch = 2002,
    AuthFailed = 2003,
    TrustRevoked = 2004,
    CertExpiredOrNotYetValid = 2005,

    // 3xxx — Protocol & Session Control
    UnsupportedVersion = 3001,
    MalformedFrame = 3002,
    UnexpectedMessage = 3003,
    ReceiverUnavailable = 3004,
    DuplicateTransfer = 3005,
    ReceiverRejected = 3006,
    ApprovalTimeout = 3007,

    // 4xxx — Storage & Path Security
    InsufficientStorage = 4001,
    InvalidPathOrFilename = 4002,
    StorageIoError = 4003,

    // 5xxx — Integrity & Resume
    IntegrityMismatch = 5001,
    TransferInterrupted = 5002,
    ResumeTokenInvalid = 5003,
    ResumeInProgress = 5004,
    ResumeExpired = 5005,
    ResumeManifestMismatch = 5006,
    ResumePrefixMismatch = 5007,
}

impl ErrorCode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(code: u16) -> Option<Self> {
        match code {
            1001 => Some(Self::ConnRefused),
            1002 => Some(Self::ConnTimeout),
            1003 => Some(Self::HostUnreachable),
            2001 => Some(Self::TlsHandshakeFailed),
            2002 => Some(Self::FingerprintMismatch),
            2003 => Some(Self::AuthFailed),
            2004 => Some(Self::TrustRevoked),
            2005 => Some(Self::CertExpiredOrNotYetValid),
            3001 => Some(Self::UnsupportedVersion),
            3002 => Some(Self::MalformedFrame),
            3003 => Some(Self::UnexpectedMessage),
            3004 => Some(Self::ReceiverUnavailable),
            3005 => Some(Self::DuplicateTransfer),
            3006 => Some(Self::ReceiverRejected),
            3007 => Some(Self::ApprovalTimeout),
            4001 => Some(Self::InsufficientStorage),
            4002 => Some(Self::InvalidPathOrFilename),
            4003 => Some(Self::StorageIoError),
            5001 => Some(Self::IntegrityMismatch),
            5002 => Some(Self::TransferInterrupted),
            5003 => Some(Self::ResumeTokenInvalid),
            5004 => Some(Self::ResumeInProgress),
            5005 => Some(Self::ResumeExpired),
            5006 => Some(Self::ResumeManifestMismatch),
            5007 => Some(Self::ResumePrefixMismatch),
            _ => None,
        }
    }

    pub const fn symbolic(self) -> &'static str {
        match self {
            Self::ConnRefused => "CONN_REFUSED",
            Self::ConnTimeout => "CONN_TIMEOUT",
            Self::HostUnreachable => "HOST_UNREACHABLE",
            Self::TlsHandshakeFailed => "TLS_HANDSHAKE_FAILED",
            Self::FingerprintMismatch => "FINGERPRINT_MISMATCH",
            Self::AuthFailed => "AUTH_FAILED",
            Self::TrustRevoked => "TRUST_REVOKED",
            Self::CertExpiredOrNotYetValid => "CERT_EXPIRED_OR_NOT_YET_VALID",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::MalformedFrame => "MALFORMED_FRAME",
            Self::UnexpectedMessage => "UNEXPECTED_MESSAGE",
            Self::ReceiverUnavailable => "RECEIVER_UNAVAILABLE",
            Self::DuplicateTransfer => "DUPLICATE_TRANSFER",
            Self::ReceiverRejected => "RECEIVER_REJECTED",
            Self::ApprovalTimeout => "APPROVAL_TIMEOUT",
            Self::InsufficientStorage => "INSUFFICIENT_STORAGE",
            Self::InvalidPathOrFilename => "INVALID_PATH_OR_FILENAME",
            Self::StorageIoError => "STORAGE_IO_ERROR",
            Self::IntegrityMismatch => "INTEGRITY_MISMATCH",
            Self::TransferInterrupted => "TRANSFER_INTERRUPTED",
            Self::ResumeTokenInvalid => "RESUME_TOKEN_INVALID",
            Self::ResumeInProgress => "RESUME_IN_PROGRESS",
            Self::ResumeExpired => "RESUME_EXPIRED",
            Self::ResumeManifestMismatch => "RESUME_MANIFEST_MISMATCH",
            Self::ResumePrefixMismatch => "RESUME_PREFIX_MISMATCH",
        }
    }

    /// Whether an automated transport retry or resume is permitted for this error.
    /// Security errors (`2xxx`) are NEVER automatically retried.
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::ConnRefused | Self::ConnTimeout | Self::TransferInterrupted
        )
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "E{}({})", self.as_u16(), self.symbolic())
    }
}

/// Structured protocol/runtime error carrying both machine code and safe diagnostic message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FerrashError {
    pub code: ErrorCode,
    pub message: String,
}

impl FerrashError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for FerrashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for FerrashError {}

/// Emits a structured, non-sensitive diagnostic line to stderr with Unix millisecond timestamp.
/// NEVER pass private keys, pairing secrets, resume tokens, or file contents to this helper.
pub fn log_security_or_net(component: &str, event: &str, fields: &[(&str, &str)]) {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut line = format!("[{ts_ms}][Ferrash][{component}] event={event}");
    for (k, v) in fields {
        // Defensively redact sensitive keys if a caller ever passed them accidentally.
        let lower = k.to_ascii_lowercase();
        let safe_val = if lower.contains("token")
            || lower.contains("secret")
            || lower.contains("key")
            || lower.contains("password")
        {
            "<REDACTED>"
        } else {
            v
        };
        line.push(' ');
        line.push_str(k);
        line.push('=');
        line.push_str(safe_val);
    }
    eprintln!("{line}");
}
