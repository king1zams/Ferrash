//! Ferrash Protocol v2 — Normative 16-byte binary framing, manifest pagination,
//! chunk negotiation, flow control, and resume message codec.
//!
//! Synchronized with `PROTOCOL.md` and Android `FerrashProtocolV2.kt`.

use crate::config::AppConfig;
use crate::models::device::DeviceType;
use crate::network::errors::{ErrorCode, FerrashError};
use crate::network::protocol::{sanitize_device_name, validate_device_id, validate_sha256_hex};
use crate::network::transfer::digest_to_hex;
use crate::storage::file_manager::{validate_file_name, validate_relative_path};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// ALPN protocol identifiers (RFC 7301).
pub const ALPN_V2: &[u8] = b"ferrash/2";
pub const ALPN_V1: &[u8] = b"ferrash/1";

/// Protocol v2 wire version byte.
pub const WIRE_VERSION_V2: u8 = 0x02;
pub const PROTOCOL_V2_MINOR: u16 = 0;

/// Fixed binary frame header length in bytes.
pub const FRAME_HEADER_LEN: usize = 16;

/// Binary subheader length inside `FILE_CHUNK` payload (`[u32 file_index][u64 byte_offset]`).
pub const CHUNK_SUBHEADER_LEN: usize = 12;

/// Header flags.
pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_ACK_REQUIRED: u8 = 0x02;
pub const FLAG_PRIORITY: u8 = 0x04;
pub const FLAGS_RESERVED_MASK: u8 = 0xF8;

/// Chunk size negotiation bounds (64 KiB..=256 KiB, default 64 KiB, preferred 128 KiB; NOT forced to 16 KiB multiples).
pub const MIN_CHUNK_BYTES: usize = 64 * 1024;
pub const DEFAULT_CHUNK_BYTES: usize = 64 * 1024;
pub const PREFERRED_CHUNK_BYTES: usize = 128 * 1024;
pub const MAX_CHUNK_BYTES: usize = 256 * 1024;

/// Application-level credit flow control bounds.
pub const INITIAL_CREDIT_WINDOW: u32 = 2 * 1024 * 1024; // 2 MiB
pub const MAX_CREDIT_WINDOW: u32 = 4 * 1024 * 1024; // 4 MiB

/// Hard manifest and frame limits (`PROTOCOL.md` §6).
pub const MAX_FILES_PER_TRANSFER_V2: usize = 2_000;
pub const MAX_MANIFEST_PAGE_BYTES: usize = 64 * 1024;
pub const MAX_MANIFEST_PAGES: usize = 100;
pub const MAX_MANIFEST_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// Upper bound for any JSON control message payload (`PROTOCOL.md` §6).
pub const MAX_JSON_CONTROL_BYTES: usize = MAX_MANIFEST_PAGE_BYTES;

/// Default v2 capability strings.
pub const V2_CAPABILITIES: &[&str] = &[
    "manifest_pagination",
    "resume_v2",
    "window_flow_control",
    "bounded_pipeline",
];

/// Message type opcodes defined in `PROTOCOL.md` §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MsgType {
    SessionHello = 0x01,
    SessionAck = 0x02,
    Ping = 0x03,
    Pong = 0x04,
    SessionClose = 0x05,

    TransferOffer = 0x10,
    ManifestPage = 0x11,
    TransferDecision = 0x12,
    TransferCancel = 0x13,
    TransferComplete = 0x14,
    TransferCompleteAck = 0x15,

    FileStart = 0x20,
    FileChunk = 0x21,
    FileDone = 0x22,
    FileVerified = 0x23,
    WindowUpdate = 0x24,

    ResumeRequest = 0x30,
    ResumeAccept = 0x31,
    ResumeReject = 0x32,
    ResumeStatus = 0x33,
    ResumeComplete = 0x34,

    Error = 0x7F,
}

impl MsgType {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::SessionHello),
            0x02 => Some(Self::SessionAck),
            0x03 => Some(Self::Ping),
            0x04 => Some(Self::Pong),
            0x05 => Some(Self::SessionClose),
            0x10 => Some(Self::TransferOffer),
            0x11 => Some(Self::ManifestPage),
            0x12 => Some(Self::TransferDecision),
            0x13 => Some(Self::TransferCancel),
            0x14 => Some(Self::TransferComplete),
            0x15 => Some(Self::TransferCompleteAck),
            0x20 => Some(Self::FileStart),
            0x21 => Some(Self::FileChunk),
            0x22 => Some(Self::FileDone),
            0x23 => Some(Self::FileVerified),
            0x24 => Some(Self::WindowUpdate),
            0x30 => Some(Self::ResumeRequest),
            0x31 => Some(Self::ResumeAccept),
            0x32 => Some(Self::ResumeReject),
            0x33 => Some(Self::ResumeStatus),
            0x34 => Some(Self::ResumeComplete),
            0x7F => Some(Self::Error),
            _ => None,
        }
    }

    pub const fn max_payload_len(self, negotiated_max_chunk: usize) -> usize {
        match self {
            Self::SessionHello | Self::SessionAck => 16 * 1024,
            Self::Ping | Self::Pong => 64,
            Self::SessionClose
            | Self::TransferCancel
            | Self::TransferCompleteAck
            | Self::FileStart
            | Self::FileDone
            | Self::FileVerified => 4 * 1024,
            Self::TransferOffer | Self::ManifestPage => MAX_JSON_CONTROL_BYTES,
            Self::TransferDecision
            | Self::TransferComplete
            | Self::ResumeRequest
            | Self::ResumeAccept
            | Self::ResumeReject
            | Self::ResumeStatus
            | Self::ResumeComplete
            | Self::Error => 8 * 1024,
            Self::FileChunk => CHUNK_SUBHEADER_LEN + negotiated_max_chunk,
            Self::WindowUpdate => 4,
        }
    }
}

/// Decoded 16-byte binary header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub flags: u8,
    pub msg_type: MsgType,
    pub reserved: u8,
    pub stream_id: u32,
    pub msg_id: u32,
    pub payload_len: u32,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut out = [0u8; FRAME_HEADER_LEN];
        out[0] = self.version;
        out[1] = self.flags;
        out[2] = self.msg_type as u8;
        out[3] = self.reserved;
        out[4..8].copy_from_slice(&self.stream_id.to_be_bytes());
        out[8..12].copy_from_slice(&self.msg_id.to_be_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_be_bytes());
        out
    }

    /// Strictly validates all 16 header bytes BEFORE any payload memory allocation.
    pub fn decode_and_validate(
        raw: &[u8; FRAME_HEADER_LEN],
        negotiated_max_chunk: usize,
    ) -> Result<Self, FerrashError> {
        let version = raw[0];
        if version != WIRE_VERSION_V2 {
            return Err(FerrashError::new(
                ErrorCode::UnsupportedVersion,
                format!("Unsupported v2 wire version: 0x{version:02X}"),
            ));
        }

        let flags = raw[1];
        if (flags & FLAGS_RESERVED_MASK) != 0 {
            return Err(FerrashError::new(
                ErrorCode::MalformedFrame,
                format!("Non-zero reserved flag bits: 0x{flags:02X}"),
            ));
        }

        let raw_type = raw[2];
        let msg_type = MsgType::from_u8(raw_type).ok_or_else(|| {
            FerrashError::new(
                ErrorCode::UnexpectedMessage,
                format!("Unknown v2 message type: 0x{raw_type:02X}"),
            )
        })?;

        let reserved = raw[3];
        if reserved != 0 {
            return Err(FerrashError::new(
                ErrorCode::MalformedFrame,
                format!("Non-zero reserved header byte: 0x{reserved:02X}"),
            ));
        }

        let stream_id = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let msg_id = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let payload_len = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);

        if msg_id == 0 {
            return Err(FerrashError::new(
                ErrorCode::MalformedFrame,
                "Message ID must be >= 1.",
            ));
        }

        let effective_max_chunk = negotiated_max_chunk.clamp(MIN_CHUNK_BYTES, MAX_CHUNK_BYTES);
        let max_len = msg_type.max_payload_len(effective_max_chunk);
        let len_usize = payload_len as usize;

        if len_usize == 0 || len_usize > max_len {
            return Err(FerrashError::new(
                ErrorCode::MalformedFrame,
                format!(
                    "Invalid payload length {len_usize} for {:?} (allowed 1..={max_len}).",
                    msg_type
                ),
            ));
        }

        if msg_type == MsgType::WindowUpdate && len_usize != 4 {
            return Err(FerrashError::new(
                ErrorCode::MalformedFrame,
                "WINDOW_UPDATE payload must be exactly 4 bytes.",
            ));
        }

        if msg_type == MsgType::FileChunk && len_usize <= CHUNK_SUBHEADER_LEN {
            return Err(FerrashError::new(
                ErrorCode::MalformedFrame,
                "FILE_CHUNK payload must contain subheader plus at least 1 data byte.",
            ));
        }

        Ok(Self {
            version,
            flags,
            msg_type,
            reserved,
            stream_id,
            msg_id,
            payload_len,
        })
    }
}

/// File entry inside a v2 manifest (`TRANSFER_OFFER` or `MANIFEST_PAGE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntryV2 {
    pub index: u32,
    pub name: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHello {
    pub protocol_minor: u16,
    pub device_id: String,
    pub device_name: String,
    pub device_type: DeviceType,
    pub listen_port: u16,
    pub client_nonce: String,
    pub min_chunk_bytes: u32,
    pub preferred_chunk_bytes: u32,
    pub max_chunk_bytes: u32,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAck {
    pub in_reply_to: u32,
    pub protocol_minor: u16,
    pub accepted: bool,
    pub device_id: String,
    pub device_name: String,
    pub device_type: DeviceType,
    pub server_nonce: String,
    pub session_id: String,
    pub negotiated_chunk_bytes: u32,
    pub receive_ready: bool,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub error_code: Option<u16>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClose {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOfferV2 {
    pub transfer_id: String,
    pub total_files: u32,
    pub total_bytes: u64,
    pub hash_alg: String,
    pub manifest_sha256: String,
    pub manifest_pages: u32,
    #[serde(default)]
    pub files: Vec<FileEntryV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPageV2 {
    pub transfer_id: String,
    pub page_index: u32,
    pub total_pages: u32,
    pub files: Vec<FileEntryV2>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferDecisionV2 {
    pub transfer_id: String,
    pub accepted: bool,
    pub initial_window_bytes: u32,
    #[serde(default = "default_in_flight")]
    pub max_in_flight_files: u16,
    #[serde(default)]
    pub resume_token: Option<String>,
    #[serde(default)]
    pub resume_expires_unix: Option<u64>,
    #[serde(default)]
    pub error_code: Option<u16>,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_in_flight() -> u16 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCancelV2 {
    pub transfer_id: String,
    pub error_code: u16,
    #[serde(default)]
    pub keep_partial_for_resume: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCompleteV2 {
    pub transfer_id: String,
    pub files_sent: u32,
    pub transfer_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCompleteAckV2 {
    pub transfer_id: String,
    pub verified_files: u32,
    pub ok: bool,
    #[serde(default)]
    pub error_code: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStartV2 {
    pub transfer_id: String,
    pub file_index: u32,
    pub start_offset: u64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDoneV2 {
    pub transfer_id: String,
    pub file_index: u32,
    pub bytes_sent: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileVerifiedV2 {
    pub transfer_id: String,
    pub file_index: u32,
    pub ok: bool,
    #[serde(default)]
    pub error_code: Option<u16>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeRequestV2 {
    pub transfer_id: String,
    pub resume_token: String,
    pub manifest_sha256: String,
    pub file_index: u32,
    pub expected_size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeAcceptV2 {
    pub transfer_id: String,
    pub file_index: u32,
    pub resume_offset: u64,
    pub prefix_sha256: String,
    pub initial_window_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeRejectV2 {
    pub transfer_id: String,
    pub file_index: u32,
    pub error_code: u16,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeStatusV2 {
    pub transfer_id: String,
    pub file_index: u32,
    pub prefix_matched: bool,
    pub resume_offset: u64,
    /// Optional correlation to `RESUME_ACCEPT` header `msg_id` (R10; backward-compatible when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeCompleteV2 {
    pub transfer_id: String,
    pub verified_files: u32,
    pub transfer_sha256: String,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorV2 {
    pub error_code: u16,
    pub symbolic_code: String,
    pub message: String,
}

/// Decoded high-level v2 frame payload.
/// For `FileChunk`, data bytes are written directly into the caller's reusable buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2FrameBody {
    SessionHello(SessionHello),
    SessionAck(SessionAck),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    SessionClose(SessionClose),
    TransferOffer(TransferOfferV2),
    ManifestPage(ManifestPageV2),
    TransferDecision(TransferDecisionV2),
    TransferCancel(TransferCancelV2),
    TransferComplete(TransferCompleteV2),
    TransferCompleteAck(TransferCompleteAckV2),
    FileStart(FileStartV2),
    FileChunk {
        file_index: u32,
        byte_offset: u64,
        data_len: usize,
    },
    FileDone(FileDoneV2),
    FileVerified(FileVerifiedV2),
    WindowUpdate {
        credit_bytes: u32,
    },
    ResumeRequest(ResumeRequestV2),
    ResumeAccept(ResumeAcceptV2),
    ResumeReject(ResumeRejectV2),
    ResumeStatus(ResumeStatusV2),
    ResumeComplete(ResumeCompleteV2),
    Error(ErrorV2),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Frame {
    pub header: FrameHeader,
    pub body: V2FrameBody,
}

/// Negotiates a mutually supported chunk size in `[MIN_CHUNK_BYTES, MAX_CHUNK_BYTES]`
/// without requiring 16 KiB multiples (`PROTOCOL.md` §4).
pub fn negotiate_chunk_size(
    client_min: u32,
    client_pref: u32,
    client_max: u32,
    server_min: u32,
    server_pref: u32,
    server_max: u32,
) -> Result<u32, FerrashError> {
    let low = client_min
        .max(server_min)
        .max(MIN_CHUNK_BYTES as u32);
    let high = client_max
        .min(server_max)
        .min(MAX_CHUNK_BYTES as u32);
    if low > high {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            format!("No overlapping chunk size range: min={low}, max={high}"),
        ));
    }
    let desired = client_pref.min(server_pref);
    Ok(desired.clamp(low, high))
}

/// Computes canonical manifest SHA-256 over all files sorted by `index`:
/// `"{index}\t{relative_path_or_name}\t{size_bytes}\n"`.
pub fn compute_manifest_sha256(files: &[FileEntryV2]) -> String {
    let mut sorted: Vec<&FileEntryV2> = files.iter().collect();
    sorted.sort_by_key(|f| f.index);
    let mut hasher = Sha256::new();
    for entry in sorted {
        let canonical_path = entry.relative_path.as_deref().unwrap_or(&entry.name);
        let line = format!("{}\t{}\t{}\n", entry.index, canonical_path, entry.size_bytes);
        hasher.update(line.as_bytes());
    }
    digest_to_hex(&hasher.finalize())
}

/// Computes transfer-level integrity digest over `(file_index, file_sha256_lower)` pairs.
pub fn compute_transfer_sha256(file_hashes: &[(u32, String)]) -> String {
    let mut sorted: Vec<(u32, String)> = file_hashes
        .iter()
        .map(|(idx, h)| (*idx, h.to_ascii_lowercase()))
        .collect();
    sorted.sort_by_key(|(idx, _)| *idx);
    let mut hasher = Sha256::new();
    for (idx, h) in sorted {
        let line = format!("{idx}\t{h}\n");
        hasher.update(line.as_bytes());
    }
    digest_to_hex(&hasher.finalize())
}

/// Validates a single manifest file entry (filename, relative path, index, and size bounds).
pub fn validate_file_entry(entry: &FileEntryV2) -> Result<(), FerrashError> {
    if entry.size_bytes > crate::network::protocol::MAX_FILE_SIZE_BYTES {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            format!(
                "File '{}' size {} exceeds maximum allowed ({} bytes).",
                entry.name,
                entry.size_bytes,
                crate::network::protocol::MAX_FILE_SIZE_BYTES
            ),
        ));
    }
    validate_file_name(&entry.name).map_err(|e| {
        FerrashError::new(
            ErrorCode::InvalidPathOrFilename,
            format!("Invalid file name '{}': {e}", entry.name),
        )
    })?;
    if let Some(rel) = entry.relative_path.as_deref() {
        let clean = validate_relative_path(rel).map_err(|e| {
            FerrashError::new(
                ErrorCode::InvalidPathOrFilename,
                format!("Invalid relative path '{rel}': {e}"),
            )
        })?;
        // Leaf name of relative_path must match `entry.name` so sender cannot spoof display name vs path.
        let leaf = clean
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if leaf != entry.name {
            return Err(FerrashError::new(
                ErrorCode::InvalidPathOrFilename,
                format!(
                    "Manifest entry name '{}' does not match relative_path leaf '{leaf}'.",
                    entry.name
                ),
            ));
        }
    }
    Ok(())
}

/// Splits a file manifest into bounded JSON pages (`<= MAX_MANIFEST_PAGE_BYTES` each).
/// Returns `(inline_files, pages)`: when all files fit inside a single `TRANSFER_OFFER` safely,
/// `pages` is empty (`manifest_pages = 0`); otherwise `inline_files` is empty and `pages` carries all entries.
pub fn paginate_manifest(
    transfer_id: &str,
    files: &[FileEntryV2],
) -> Result<(Vec<FileEntryV2>, Vec<ManifestPageV2>), FerrashError> {
    if files.is_empty() || files.len() > MAX_FILES_PER_TRANSFER_V2 {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            format!(
                "Manifest file count {} out of bounds (1..={MAX_FILES_PER_TRANSFER_V2}).",
                files.len()
            ),
        ));
    }

    let mut total_bytes: u64 = 0;
    for (expected_idx, entry) in files.iter().enumerate() {
        if entry.index as usize != expected_idx {
            return Err(FerrashError::new(
                ErrorCode::MalformedFrame,
                "Manifest indices must be contiguous 0..N-1.",
            ));
        }
        validate_file_entry(entry)?;
        total_bytes = total_bytes.checked_add(entry.size_bytes).ok_or_else(|| {
            FerrashError::new(ErrorCode::MalformedFrame, "Total transfer size overflow.")
        })?;
    }

    // Check if the full TransferOffer fits comfortably within MAX_MANIFEST_PAGE_BYTES.
    let probe_offer = TransferOfferV2 {
        transfer_id: transfer_id.to_string(),
        total_files: files.len() as u32,
        total_bytes,
        hash_alg: "sha256".to_string(),
        manifest_sha256: "0".repeat(64),
        manifest_pages: 0,
        files: files.to_vec(),
    };
    let inline_bytes = serde_json::to_vec(&probe_offer).map_err(|e| {
        FerrashError::new(ErrorCode::MalformedFrame, format!("JSON encode error: {e}"))
    })?;
    if inline_bytes.len() <= MAX_MANIFEST_PAGE_BYTES {
        return Ok((files.to_vec(), Vec::new()));
    }

    // Paginate conservatively so every page serializes strictly <= MAX_MANIFEST_PAGE_BYTES.
    const PAGE_BUDGET: usize = MAX_MANIFEST_PAGE_BYTES - 512;
    let mut raw_pages: Vec<Vec<FileEntryV2>> = Vec::new();
    let mut current: Vec<FileEntryV2> = Vec::new();
    let mut current_est: usize = 128;
    let mut aggregate_bytes: usize = 0;

    for entry in files {
        let item_len = serde_json::to_vec(entry)
            .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?
            .len()
            + 2;
        if !current.is_empty() && current_est + item_len > PAGE_BUDGET {
            aggregate_bytes += current_est;
            raw_pages.push(std::mem::take(&mut current));
            current_est = 128;
        }
        current_est += item_len;
        current.push(entry.clone());
    }
    if !current.is_empty() {
        aggregate_bytes += current_est;
        raw_pages.push(current);
    }

    if raw_pages.len() > MAX_MANIFEST_PAGES || aggregate_bytes > MAX_MANIFEST_TOTAL_BYTES {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            "Manifest exceeds maximum allowed pages or aggregate byte budget.",
        ));
    }

    let total_pages = raw_pages.len() as u32;
    let pages: Vec<ManifestPageV2> = raw_pages
        .into_iter()
        .enumerate()
        .map(|(idx, page_files)| ManifestPageV2 {
            transfer_id: transfer_id.to_string(),
            page_index: idx as u32,
            total_pages,
            files: page_files,
        })
        .collect();

    Ok((Vec::new(), pages))
}

/// Validates decoded v2 message contents according to `PROTOCOL.md`.
pub fn validate_v2_body(body: &V2FrameBody) -> Result<(), FerrashError> {
    match body {
        V2FrameBody::SessionHello(h) => {
            validate_device_id(&h.device_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            sanitize_device_name(&h.device_name)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            if !AppConfig::is_valid_port(h.listen_port) {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "listen_port must be 1024..=65535",
                ));
            }
            validate_sha256_hex(&h.client_nonce).map_err(|_| {
                FerrashError::new(ErrorCode::MalformedFrame, "client_nonce must be 64 hex chars")
            })?;
            if h.min_chunk_bytes < MIN_CHUNK_BYTES as u32
                || h.max_chunk_bytes > MAX_CHUNK_BYTES as u32
                || h.min_chunk_bytes > h.max_chunk_bytes
            {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "Invalid chunk size bounds in SESSION_HELLO",
                ));
            }
            Ok(())
        }
        V2FrameBody::SessionAck(a) => {
            validate_device_id(&a.device_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            sanitize_device_name(&a.device_name)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            validate_sha256_hex(&a.server_nonce).map_err(|_| {
                FerrashError::new(ErrorCode::MalformedFrame, "server_nonce must be 64 hex chars")
            })?;
            validate_device_id(&a.session_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            if a.accepted
                && ((a.negotiated_chunk_bytes as usize) < MIN_CHUNK_BYTES
                    || (a.negotiated_chunk_bytes as usize) > MAX_CHUNK_BYTES)
            {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "negotiated_chunk_bytes out of permitted bounds",
                ));
            }
            Ok(())
        }
        V2FrameBody::TransferOffer(o) => {
            validate_device_id(&o.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            if o.total_files == 0 || (o.total_files as usize) > MAX_FILES_PER_TRANSFER_V2 {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "total_files out of range",
                ));
            }
            if !o.hash_alg.eq_ignore_ascii_case("sha256") {
                return Err(FerrashError::new(
                    ErrorCode::UnsupportedVersion,
                    "Only sha256 hash_alg is supported in v2.0",
                ));
            }
            validate_sha256_hex(&o.manifest_sha256).map_err(|_| {
                FerrashError::new(ErrorCode::MalformedFrame, "Invalid manifest_sha256")
            })?;
            if (o.manifest_pages as usize) > MAX_MANIFEST_PAGES {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "manifest_pages exceeds limit",
                ));
            }
            if o.manifest_pages == 0 {
                if o.files.len() != o.total_files as usize {
                    return Err(FerrashError::new(
                        ErrorCode::MalformedFrame,
                        "Inline files count does not match total_files",
                    ));
                }
                let mut sum: u64 = 0;
                for (i, f) in o.files.iter().enumerate() {
                    if f.index as usize != i {
                        return Err(FerrashError::new(
                            ErrorCode::MalformedFrame,
                            "Non-contiguous file index in inline manifest",
                        ));
                    }
                    validate_file_entry(f)?;
                    sum = sum.checked_add(f.size_bytes).ok_or_else(|| {
                        FerrashError::new(ErrorCode::MalformedFrame, "total_bytes overflow")
                    })?;
                }
                if sum != o.total_bytes {
                    return Err(FerrashError::new(
                        ErrorCode::MalformedFrame,
                        "total_bytes mismatch against inline files",
                    ));
                }
                let computed = compute_manifest_sha256(&o.files);
                if !computed.eq_ignore_ascii_case(&o.manifest_sha256) {
                    return Err(FerrashError::new(
                        ErrorCode::IntegrityMismatch,
                        "manifest_sha256 mismatch on inline TRANSFER_OFFER",
                    ));
                }
            } else if !o.files.is_empty() {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "Inline files must be empty when manifest_pages > 0",
                ));
            }
            Ok(())
        }
        V2FrameBody::ManifestPage(p) => {
            validate_device_id(&p.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            if p.total_pages == 0
                || (p.total_pages as usize) > MAX_MANIFEST_PAGES
                || p.page_index >= p.total_pages
                || p.files.is_empty()
            {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "Invalid manifest page indices or empty page",
                ));
            }
            for f in &p.files {
                validate_file_entry(f)?;
            }
            Ok(())
        }
        V2FrameBody::TransferDecision(d) => {
            validate_device_id(&d.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            if d.accepted && (d.initial_window_bytes == 0 || d.initial_window_bytes > MAX_CREDIT_WINDOW) {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "initial_window_bytes out of bounds",
                ));
            }
            if let Some(tok) = d.resume_token.as_deref() {
                validate_sha256_hex(tok).map_err(|_| {
                    FerrashError::new(ErrorCode::MalformedFrame, "resume_token must be 64 hex chars")
                })?;
            }
            Ok(())
        }
        V2FrameBody::TransferCancel(c) => {
            validate_device_id(&c.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            Ok(())
        }
        V2FrameBody::TransferComplete(c) => {
            validate_device_id(&c.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            validate_sha256_hex(&c.transfer_sha256).map_err(|_| {
                FerrashError::new(ErrorCode::MalformedFrame, "Invalid transfer_sha256")
            })?;
            Ok(())
        }
        V2FrameBody::TransferCompleteAck(a) => {
            validate_device_id(&a.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            Ok(())
        }
        V2FrameBody::FileStart(s) => {
            validate_device_id(&s.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            if s.start_offset > s.size_bytes {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "start_offset exceeds size_bytes",
                ));
            }
            Ok(())
        }
        V2FrameBody::FileDone(d) => {
            validate_device_id(&d.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            validate_sha256_hex(&d.sha256)
                .map_err(|_| FerrashError::new(ErrorCode::MalformedFrame, "Invalid file sha256"))?;
            Ok(())
        }
        V2FrameBody::FileVerified(v) => {
            validate_device_id(&v.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            Ok(())
        }
        V2FrameBody::WindowUpdate { credit_bytes } => {
            if *credit_bytes == 0 || *credit_bytes > MAX_CREDIT_WINDOW {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "WINDOW_UPDATE credit_bytes out of bounds",
                ));
            }
            Ok(())
        }
        V2FrameBody::ResumeRequest(r) => {
            validate_device_id(&r.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            validate_sha256_hex(&r.resume_token).map_err(|_| {
                FerrashError::new(ErrorCode::ResumeTokenInvalid, "Malformed resume_token")
            })?;
            validate_sha256_hex(&r.manifest_sha256).map_err(|_| {
                FerrashError::new(ErrorCode::MalformedFrame, "Invalid manifest_sha256")
            })?;
            Ok(())
        }
        V2FrameBody::ResumeAccept(a) => {
            validate_device_id(&a.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            validate_sha256_hex(&a.prefix_sha256).map_err(|_| {
                FerrashError::new(ErrorCode::MalformedFrame, "Invalid prefix_sha256")
            })?;
            if a.initial_window_bytes == 0 || a.initial_window_bytes > MAX_CREDIT_WINDOW {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "Invalid initial_window_bytes in RESUME_ACCEPT",
                ));
            }
            Ok(())
        }
        V2FrameBody::ResumeReject(r) => {
            validate_device_id(&r.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            Ok(())
        }
        V2FrameBody::ResumeStatus(s) => {
            validate_device_id(&s.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            Ok(())
        }
        V2FrameBody::ResumeComplete(c) => {
            validate_device_id(&c.transfer_id)
                .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
            validate_sha256_hex(&c.transfer_sha256).map_err(|_| {
                FerrashError::new(ErrorCode::MalformedFrame, "Invalid transfer_sha256")
            })?;
            Ok(())
        }
        V2FrameBody::Error(e) => {
            if e.symbolic_code.trim().is_empty() {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "ERROR symbolic_code must not be empty",
                ));
            }
            Ok(())
        }
        V2FrameBody::Ping(_)
        | V2FrameBody::Pong(_)
        | V2FrameBody::SessionClose(_)
        | V2FrameBody::FileChunk { .. } => Ok(()),
    }
}

/// Writes a JSON control frame as a single coalesced buffer `[16B header + JSON payload]`.
pub async fn write_v2_json<W, T>(
    writer: &mut W,
    msg_type: MsgType,
    flags: u8,
    stream_id: u32,
    msg_id: u32,
    payload_obj: &T,
) -> Result<(), FerrashError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let json_bytes = serde_json::to_vec(payload_obj)
        .map_err(|e| FerrashError::new(ErrorCode::MalformedFrame, e.to_string()))?;
    let max_len = msg_type.max_payload_len(MAX_CHUNK_BYTES);
    if json_bytes.is_empty() || json_bytes.len() > max_len {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            format!("Control message {:?} exceeds limit ({} > {max_len})", msg_type, json_bytes.len()),
        ));
    }

    let header = FrameHeader {
        version: WIRE_VERSION_V2,
        flags: flags & !FLAGS_RESERVED_MASK,
        msg_type,
        reserved: 0,
        stream_id,
        msg_id,
        payload_len: json_bytes.len() as u32,
    };

    let mut frame_buf = Vec::with_capacity(FRAME_HEADER_LEN + json_bytes.len());
    frame_buf.extend_from_slice(&header.encode());
    frame_buf.extend_from_slice(&json_bytes);
    writer
        .write_all(&frame_buf)
        .await
        .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
    Ok(())
}

/// Writes a binary `FILE_CHUNK` frame in a single coalesced `write_all` using a caller-owned
/// reusable buffer whose data payload already sits at `coalesced_buf[28..28 + data_len]`.
#[allow(clippy::too_many_arguments)]
pub async fn write_v2_chunk_in_place<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u32,
    msg_id: u32,
    file_index: u32,
    byte_offset: u64,
    coalesced_buf: &mut [u8],
    data_len: usize,
    negotiated_max_chunk: usize,
) -> Result<(), FerrashError> {
    if data_len == 0 || data_len > negotiated_max_chunk {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            format!("Invalid FILE_CHUNK data length {data_len}"),
        ));
    }
    let total_frame_len = FRAME_HEADER_LEN + CHUNK_SUBHEADER_LEN + data_len;
    if coalesced_buf.len() < total_frame_len {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            "Coalesced chunk buffer too small",
        ));
    }

    let header = FrameHeader {
        version: WIRE_VERSION_V2,
        flags: 0,
        msg_type: MsgType::FileChunk,
        reserved: 0,
        stream_id,
        msg_id,
        payload_len: (CHUNK_SUBHEADER_LEN + data_len) as u32,
    };

    coalesced_buf[0..FRAME_HEADER_LEN].copy_from_slice(&header.encode());
    coalesced_buf[16..20].copy_from_slice(&file_index.to_be_bytes());
    coalesced_buf[20..28].copy_from_slice(&byte_offset.to_be_bytes());

    writer
        .write_all(&coalesced_buf[..total_frame_len])
        .await
        .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
    Ok(())
}

/// Writes a binary 20-byte `WINDOW_UPDATE` frame (`16B header + 4B credit_bytes`).
pub async fn write_v2_window_update<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u32,
    msg_id: u32,
    credit_bytes: u32,
) -> Result<(), FerrashError> {
    if credit_bytes == 0 || credit_bytes > MAX_CREDIT_WINDOW {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            "WINDOW_UPDATE credit out of bounds",
        ));
    }
    let header = FrameHeader {
        version: WIRE_VERSION_V2,
        flags: FLAG_PRIORITY,
        msg_type: MsgType::WindowUpdate,
        reserved: 0,
        stream_id,
        msg_id,
        payload_len: 4,
    };
    let mut buf = [0u8; FRAME_HEADER_LEN + 4];
    buf[0..FRAME_HEADER_LEN].copy_from_slice(&header.encode());
    buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + 4].copy_from_slice(&credit_bytes.to_be_bytes());
    writer
        .write_all(&buf)
        .await
        .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
    Ok(())
}

/// Writes a `PING` or `PONG` binary frame.
pub async fn write_v2_ping_pong<W: AsyncWrite + Unpin>(
    writer: &mut W,
    is_pong: bool,
    msg_id: u32,
    payload: &[u8],
) -> Result<(), FerrashError> {
    if payload.is_empty() || payload.len() > 64 {
        return Err(FerrashError::new(
            ErrorCode::MalformedFrame,
            "PING/PONG payload must be 1..=64 bytes",
        ));
    }
    let msg_type = if is_pong { MsgType::Pong } else { MsgType::Ping };
    let header = FrameHeader {
        version: WIRE_VERSION_V2,
        flags: FLAG_PRIORITY,
        msg_type,
        reserved: 0,
        stream_id: 0,
        msg_id,
        payload_len: payload.len() as u32,
    };
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    buf.extend_from_slice(&header.encode());
    buf.extend_from_slice(payload);
    writer
        .write_all(&buf)
        .await
        .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
    Ok(())
}

/// Reads and strictly validates one v2 frame. For `FILE_CHUNK`, writes the raw file bytes
/// directly into `reusable_chunk_buf[..data_len]` (zero per-chunk heap allocation).
pub async fn read_v2_frame_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    reusable_chunk_buf: &mut [u8],
    negotiated_max_chunk: usize,
) -> Result<V2Frame, FerrashError> {
    let mut raw_hdr = [0u8; FRAME_HEADER_LEN];
    reader
        .read_exact(&mut raw_hdr)
        .await
        .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;

    let header = FrameHeader::decode_and_validate(&raw_hdr, negotiated_max_chunk)?;
    let len = header.payload_len as usize;

    let body = match header.msg_type {
        MsgType::FileChunk => {
            let data_len = len - CHUNK_SUBHEADER_LEN;
            if data_len > reusable_chunk_buf.len() {
                return Err(FerrashError::new(
                    ErrorCode::MalformedFrame,
                    "FILE_CHUNK exceeds receiver chunk buffer",
                ));
            }
            let mut subhdr = [0u8; CHUNK_SUBHEADER_LEN];
            reader
                .read_exact(&mut subhdr)
                .await
                .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
            let file_index = u32::from_be_bytes([subhdr[0], subhdr[1], subhdr[2], subhdr[3]]);
            let byte_offset = u64::from_be_bytes([
                subhdr[4], subhdr[5], subhdr[6], subhdr[7], subhdr[8], subhdr[9], subhdr[10],
                subhdr[11],
            ]);
            reader
                .read_exact(&mut reusable_chunk_buf[..data_len])
                .await
                .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
            V2FrameBody::FileChunk {
                file_index,
                byte_offset,
                data_len,
            }
        }
        MsgType::WindowUpdate => {
            let mut raw = [0u8; 4];
            reader
                .read_exact(&mut raw)
                .await
                .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
            V2FrameBody::WindowUpdate {
                credit_bytes: u32::from_be_bytes(raw),
            }
        }
        MsgType::Ping | MsgType::Pong => {
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
            if header.msg_type == MsgType::Ping {
                V2FrameBody::Ping(buf)
            } else {
                V2FrameBody::Pong(buf)
            }
        }
        other => {
            let mut json_buf = vec![0u8; len];
            reader
                .read_exact(&mut json_buf)
                .await
                .map_err(|e| FerrashError::new(ErrorCode::TransferInterrupted, e.to_string()))?;
            let decode_err = |e: serde_json::Error| {
                FerrashError::new(ErrorCode::MalformedFrame, format!("Invalid JSON for {other:?}: {e}"))
            };
            match other {
                MsgType::SessionHello => {
                    V2FrameBody::SessionHello(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::SessionAck => {
                    V2FrameBody::SessionAck(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::SessionClose => {
                    V2FrameBody::SessionClose(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::TransferOffer => {
                    V2FrameBody::TransferOffer(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::ManifestPage => {
                    V2FrameBody::ManifestPage(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::TransferDecision => V2FrameBody::TransferDecision(
                    serde_json::from_slice(&json_buf).map_err(decode_err)?,
                ),
                MsgType::TransferCancel => {
                    V2FrameBody::TransferCancel(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::TransferComplete => V2FrameBody::TransferComplete(
                    serde_json::from_slice(&json_buf).map_err(decode_err)?,
                ),
                MsgType::TransferCompleteAck => V2FrameBody::TransferCompleteAck(
                    serde_json::from_slice(&json_buf).map_err(decode_err)?,
                ),
                MsgType::FileStart => {
                    V2FrameBody::FileStart(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::FileDone => {
                    V2FrameBody::FileDone(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::FileVerified => {
                    V2FrameBody::FileVerified(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::ResumeRequest => {
                    V2FrameBody::ResumeRequest(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::ResumeAccept => {
                    V2FrameBody::ResumeAccept(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::ResumeReject => {
                    V2FrameBody::ResumeReject(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::ResumeStatus => {
                    V2FrameBody::ResumeStatus(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::ResumeComplete => {
                    V2FrameBody::ResumeComplete(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::Error => {
                    V2FrameBody::Error(serde_json::from_slice(&json_buf).map_err(decode_err)?)
                }
                MsgType::FileChunk | MsgType::WindowUpdate | MsgType::Ping | MsgType::Pong => {
                    unreachable!()
                }
            }
        }
    };

    validate_v2_body(&body)?;
    Ok(V2Frame { header, body })
}
