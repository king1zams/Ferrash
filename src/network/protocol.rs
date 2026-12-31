//! Protokol komunikasi ber-frame Ferrash (lintas platform Windows ↔ Android di atas TLS 1.3).
//!
//! Format frame di atas stream TLS:
//! `[1-byte frame_tag][4-byte big-endian u32 payload_length][payload bytes]`
//! - `FRAME_TAG_JSON  (0x01)`: pesan kontrol UTF-8 JSON (batas maksimum 16 KB).
//! - `FRAME_TAG_CHUNK (0x02)`: potongan biner file mentah (batas maksimum 64 KB).
//!
//! Desain ini membuat:
//! - File besar mengalir langsung dalam chunk 64 KB tanpa base64 overhead dan tanpa memuat file ke RAM.
//! - Pesan `TransferCancel` dapat dikirim kapan saja di antara chunk untuk pembatalan yang bersih.
//! - Mudah diimplementasikan di Android menggunakan `DataInputStream` / `DataOutputStream` + JSON.

use crate::config::{AppConfig, PROTOCOL_VERSION};
use crate::models::device::DeviceType;
use crate::storage::file_manager::{
    is_spoofing_unicode_char, validate_file_name, validate_relative_path,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Service type mDNS standar Ferrash (kompatibel dengan Android `NsdManager`).
pub const MDNS_SERVICE_TYPE: &str = "_ferrash._tcp.local.";

/// Tag frame untuk pesan kontrol JSON.
pub const FRAME_TAG_JSON: u8 = 0x01;
/// Tag frame untuk potongan data file biner mentah.
pub const FRAME_TAG_CHUNK: u8 = 0x02;

/// Batas ukuran maksimum satu pesan kontrol JSON (16 KB) untuk mencegah DoS memori.
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 16 * 1024;

/// Ukuran chunk transfer file (64 KB) — seimbang antara throughput LAN & responsivitas cancel.
pub const CHUNK_SIZE: usize = 64 * 1024;

/// Batas jumlah maksimum file dalam satu permintaan transfer agar metadata tetap terkendali.
pub const MAX_FILES_PER_OFFER: usize = 500;

/// Batas wajar ukuran satu file (1 PiB) untuk mencegah integer overflow lintas platform (u64/i64).
pub const MAX_FILE_SIZE_BYTES: u64 = 1u64 << 50;

/// Panjang maksimum untuk field identitas seperti `device_id` dan `device_name`.
pub const MAX_IDENTITY_FIELD_LEN: usize = 64;

/// Daftar kemampuan protokol yang didukung oleh Ferrash.
pub const STAGE3_CAPABILITIES: &[&str] = &["tls_v1", "handshake_v1", "file_transfer_v1"];

/// Metadata satu file di dalam permintaan transfer (`TransferOffer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferFileMeta {
    pub name: String,
    pub size_bytes: u64,
    /// Path relatif di dalam folder (pakai `/`, misal `"Liburan/Hari1/foto.jpg"`).
    /// `None` untuk file tunggal biasa agar tetap kompatibel dengan Ferrash v1.0.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
}

/// Frame tingkat rendah yang dibaca dari stream TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    Json(ProtocolMessage),
    Chunk(Vec<u8>),
}

/// Pesan kontrol protokol Ferrash yang diserialisasi ke JSON bertag (`"type": "..."`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProtocolMessage {
    /// Pesan pembuka handshake identitas perangkat.
    Hello {
        device_id: String,
        device_name: String,
        device_type: DeviceType,
        protocol_version: String,
        listen_port: u16,
        #[serde(default)]
        cert_fingerprint: Option<String>,
        #[serde(default)]
        capabilities: Vec<String>,
    },
    /// Balasan handshake dari perangkat penerima.
    HelloAck {
        device_id: String,
        device_name: String,
        device_type: DeviceType,
        protocol_version: String,
        accepted: bool,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        cert_fingerprint: Option<String>,
        #[serde(default)]
        capabilities: Vec<String>,
    },
    /// Permintaan pengiriman satu atau banyak file sebelum satu byte data pun dikirim.
    TransferOffer {
        transfer_id: String,
        sender_id: String,
        sender_name: String,
        sender_type: DeviceType,
        protocol_version: String,
        #[serde(default)]
        sender_fingerprint: Option<String>,
        files: Vec<TransferFileMeta>,
    },
    /// Keputusan eksplisit pengguna penerima (Accept / Reject).
    TransferDecision {
        transfer_id: String,
        accepted: bool,
        #[serde(default)]
        reason: Option<String>,
    },
    /// Penanda dimulainya aliran chunk biner untuk file ke-`file_index`.
    FileStart {
        transfer_id: String,
        file_index: u32,
        file_name: String,
        size_bytes: u64,
    },
    /// Penanda selesainya seluruh chunk untuk file ke-`file_index`, membawa checksum SHA-256.
    FileDone {
        transfer_id: String,
        file_index: u32,
        sha256: String,
    },
    /// Konfirmasi hasil verifikasi SHA-256 dari penerima ke pengirim.
    FileVerified {
        transfer_id: String,
        file_index: u32,
        ok: bool,
        #[serde(default)]
        message: Option<String>,
    },
    /// Penanda seluruh file dalam batch transfer selesai dan terverifikasi.
    TransferComplete { transfer_id: String },
    /// Pembatalan transfer dari salah satu sisi kapan saja.
    TransferCancel { transfer_id: String, reason: String },
    /// Pesan error terstruktur apabila permintaan tidak valid atau gagal.
    Error { code: String, message: String },
}

/// Error yang dapat terjadi saat serialisasi, framing, atau validasi pesan protokol.
#[derive(Debug)]
pub enum ProtocolError {
    Io(std::io::Error),
    Json(serde_json::Error),
    UnknownFrameTag(u8),
    EmptyMessage,
    MessageTooLarge { size: usize, max: usize },
    InvalidField { field: &'static str, detail: String },
    UnsupportedVersion { remote: String, local: &'static str },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Io(e) => write!(f, "Network I/O error: {e}"),
            ProtocolError::Json(e) => write!(f, "Invalid protocol payload: {e}"),
            ProtocolError::UnknownFrameTag(tag) => {
                write!(f, "Unsupported protocol frame tag: 0x{tag:02X}")
            }
            ProtocolError::EmptyMessage => write!(f, "Received an empty protocol frame."),
            ProtocolError::MessageTooLarge { size, max } => {
                write!(
                    f,
                    "Protocol frame too large ({size} bytes, max {max} bytes)."
                )
            }
            ProtocolError::InvalidField { field, detail } => {
                write!(f, "Invalid field '{field}': {detail}")
            }
            ProtocolError::UnsupportedVersion { remote, local } => {
                write!(
                    f,
                    "Incompatible protocol version (remote v{remote}, local v{local})."
                )
            }
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<std::io::Error> for ProtocolError {
    fn from(value: std::io::Error) -> Self {
        ProtocolError::Io(value)
    }
}

impl From<serde_json::Error> for ProtocolError {
    fn from(value: serde_json::Error) -> Self {
        ProtocolError::Json(value)
    }
}

/// Memvalidasi nama perangkat dari peer (menolak kosong, kontrol, BiDi override, dan zero-width — F14).
pub fn sanitize_device_name(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::InvalidField {
            field: "device_name",
            detail: "must not be empty".to_string(),
        });
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c == '\0' || is_spoofing_unicode_char(c))
    {
        return Err(ProtocolError::InvalidField {
            field: "device_name",
            detail: "contains control, BiDi override, or zero-width characters".to_string(),
        });
    }
    if trimmed.chars().count() > MAX_IDENTITY_FIELD_LEN {
        return Err(ProtocolError::InvalidField {
            field: "device_name",
            detail: format!("exceeds {MAX_IDENTITY_FIELD_LEN} characters"),
        });
    }

    Ok(trimmed.to_string())
}

/// Memvalidasi ID unik (device_id / transfer_id) agar hanya berisi ASCII aman.
pub fn validate_device_id(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IDENTITY_FIELD_LEN {
        return Err(ProtocolError::InvalidField {
            field: "device_id",
            detail: format!("length must be 1..={MAX_IDENTITY_FIELD_LEN}"),
        });
    }

    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ProtocolError::InvalidField {
            field: "device_id",
            detail: "contains disallowed characters".to_string(),
        });
    }

    Ok(trimmed.to_string())
}

/// Memvalidasi string checksum SHA-256 (harus tepat 64 karakter hex).
pub fn validate_sha256_hex(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ProtocolError::InvalidField {
            field: "sha256",
            detail: "must be a 64-character hexadecimal SHA-256 digest".to_string(),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Memeriksa kecocokan major version protokol (misal `"1.0"` kompatibel dengan `"1.2"`).
pub fn is_compatible_protocol(remote_version: &str) -> bool {
    let local_major = PROTOCOL_VERSION.split('.').next().unwrap_or("");
    let remote_major = remote_version.trim().split('.').next().unwrap_or("");
    !local_major.is_empty() && local_major == remote_major
}

/// Memvalidasi seluruh field pesan protokol yang diterima dari jaringan sebelum dipakai.
pub fn validate_message(msg: &ProtocolMessage) -> Result<(), ProtocolError> {
    match msg {
        ProtocolMessage::Hello {
            device_id,
            device_name,
            protocol_version,
            listen_port,
            ..
        } => {
            validate_device_id(device_id)?;
            sanitize_device_name(device_name)?;
            if !AppConfig::is_valid_port(*listen_port) {
                return Err(ProtocolError::InvalidField {
                    field: "listen_port",
                    detail: "must be between 1024 and 65535".to_string(),
                });
            }
            if !is_compatible_protocol(protocol_version) {
                return Err(ProtocolError::UnsupportedVersion {
                    remote: protocol_version.clone(),
                    local: PROTOCOL_VERSION,
                });
            }
            Ok(())
        }
        ProtocolMessage::HelloAck {
            device_id,
            device_name,
            protocol_version,
            ..
        } => {
            validate_device_id(device_id)?;
            sanitize_device_name(device_name)?;
            if !is_compatible_protocol(protocol_version) {
                return Err(ProtocolError::UnsupportedVersion {
                    remote: protocol_version.clone(),
                    local: PROTOCOL_VERSION,
                });
            }
            Ok(())
        }
        ProtocolMessage::TransferOffer {
            transfer_id,
            sender_id,
            sender_name,
            protocol_version,
            files,
            ..
        } => {
            validate_device_id(transfer_id)?;
            validate_device_id(sender_id)?;
            sanitize_device_name(sender_name)?;
            if !is_compatible_protocol(protocol_version) {
                return Err(ProtocolError::UnsupportedVersion {
                    remote: protocol_version.clone(),
                    local: PROTOCOL_VERSION,
                });
            }
            if files.is_empty() || files.len() > MAX_FILES_PER_OFFER {
                return Err(ProtocolError::InvalidField {
                    field: "files",
                    detail: format!("file count must be 1..={MAX_FILES_PER_OFFER}"),
                });
            }
            let mut total_bytes: u64 = 0;
            for file in files {
                validate_file_name(&file.name).map_err(|e| ProtocolError::InvalidField {
                    field: "files.name",
                    detail: e.to_string(),
                })?;
                if file.size_bytes > MAX_FILE_SIZE_BYTES {
                    return Err(ProtocolError::InvalidField {
                        field: "files.size_bytes",
                        detail: format!(
                            "file '{}' size {} exceeds maximum allowed ({MAX_FILE_SIZE_BYTES} bytes)",
                            file.name, file.size_bytes
                        ),
                    });
                }
                total_bytes = total_bytes.checked_add(file.size_bytes).ok_or_else(|| {
                    ProtocolError::InvalidField {
                        field: "files.size_bytes",
                        detail: "total transfer size overflows 64-bit integer".to_string(),
                    }
                })?;
                if let Some(rel) = file.relative_path.as_deref() {
                    let clean = validate_relative_path(rel).map_err(|e| {
                        ProtocolError::InvalidField {
                            field: "files.relative_path",
                            detail: e.to_string(),
                        }
                    })?;
                    let leaf = clean.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if leaf != file.name {
                        return Err(ProtocolError::InvalidField {
                            field: "files.relative_path",
                            detail: "leaf filename does not match file.name".to_string(),
                        });
                    }
                }
            }
            let _ = total_bytes;
            Ok(())
        }
        ProtocolMessage::TransferDecision { transfer_id, .. }
        | ProtocolMessage::TransferComplete { transfer_id }
        | ProtocolMessage::TransferCancel { transfer_id, .. }
        | ProtocolMessage::FileVerified { transfer_id, .. } => {
            validate_device_id(transfer_id)?;
            Ok(())
        }
        ProtocolMessage::FileStart {
            transfer_id,
            file_name,
            size_bytes,
            ..
        } => {
            validate_device_id(transfer_id)?;
            validate_file_name(file_name).map_err(|e| ProtocolError::InvalidField {
                field: "file_name",
                detail: e.to_string(),
            })?;
            if *size_bytes > MAX_FILE_SIZE_BYTES {
                return Err(ProtocolError::InvalidField {
                    field: "size_bytes",
                    detail: format!("file size exceeds maximum allowed ({MAX_FILE_SIZE_BYTES} bytes)"),
                });
            }
            Ok(())
        }
        ProtocolMessage::FileDone {
            transfer_id,
            sha256,
            ..
        } => {
            validate_device_id(transfer_id)?;
            validate_sha256_hex(sha256)?;
            Ok(())
        }
        ProtocolMessage::Error { code, message } => {
            if code.trim().is_empty() || message.trim().is_empty() {
                return Err(ProtocolError::InvalidField {
                    field: "error",
                    detail: "code and message must not be empty".to_string(),
                });
            }
            Ok(())
        }
    }
}

/// Menulis satu pesan kontrol JSON secara coalesced (`[0x01][4-byte u32 BE length][JSON]`).
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &ProtocolMessage,
) -> Result<(), ProtocolError> {
    let payload = serde_json::to_vec(message)?;
    if payload.len() > MAX_CONTROL_MESSAGE_BYTES {
        return Err(ProtocolError::MessageTooLarge {
            size: payload.len(),
            max: MAX_CONTROL_MESSAGE_BYTES,
        });
    }

    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(FRAME_TAG_JSON);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Menulis satu potongan biner file (chunk) menggunakan buffer coalesced tunggal
/// (`buf[5..5+len]` sudah berisi data mentah) untuk menghindari write terpisah 5-byte.
pub async fn write_chunk_frame_coalesced<W: AsyncWrite + Unpin>(
    writer: &mut W,
    coalesced_buf: &mut [u8],
    data_len: usize,
) -> Result<(), ProtocolError> {
    if data_len == 0 {
        return Err(ProtocolError::EmptyMessage);
    }
    if data_len > CHUNK_SIZE || coalesced_buf.len() < 5 + data_len {
        return Err(ProtocolError::MessageTooLarge {
            size: data_len,
            max: CHUNK_SIZE,
        });
    }
    coalesced_buf[0] = FRAME_TAG_CHUNK;
    coalesced_buf[1..5].copy_from_slice(&(data_len as u32).to_be_bytes());
    writer.write_all(&coalesced_buf[..5 + data_len]).await?;
    Ok(())
}

/// Menulis satu potongan biner file (chunk) dengan header `[0x02][4-byte u32 BE length][raw bytes]`.
pub async fn write_chunk_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    chunk: &[u8],
) -> Result<(), ProtocolError> {
    if chunk.is_empty() {
        return Err(ProtocolError::EmptyMessage);
    }
    if chunk.len() > CHUNK_SIZE {
        return Err(ProtocolError::MessageTooLarge {
            size: chunk.len(),
            max: CHUNK_SIZE,
        });
    }

    let mut frame = Vec::with_capacity(5 + chunk.len());
    frame.push(FRAME_TAG_CHUNK);
    frame.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
    frame.extend_from_slice(chunk);
    writer.write_all(&frame).await?;
    Ok(())
}

/// Outcome of reading a v1 wire frame into a caller-owned reusable chunk buffer (zero per-chunk alloc).
pub enum WireFrameRef {
    Json(ProtocolMessage),
    Chunk(usize),
}

/// Membaca satu frame protokol v1 tanpa alokasi per chunk (menulis chunk langsung ke `chunk_buf`).
pub async fn read_wire_frame_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    chunk_buf: &mut [u8],
) -> Result<WireFrameRef, ProtocolError> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let tag = header[0];
    let payload_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;

    match tag {
        FRAME_TAG_JSON => {
            if payload_len == 0 {
                return Err(ProtocolError::EmptyMessage);
            }
            if payload_len > MAX_CONTROL_MESSAGE_BYTES {
                return Err(ProtocolError::MessageTooLarge {
                    size: payload_len,
                    max: MAX_CONTROL_MESSAGE_BYTES,
                });
            }

            let mut payload = vec![0u8; payload_len];
            reader.read_exact(&mut payload).await?;
            let message: ProtocolMessage = serde_json::from_slice(&payload)?;
            validate_message(&message)?;
            Ok(WireFrameRef::Json(message))
        }
        FRAME_TAG_CHUNK => {
            if payload_len == 0 {
                return Err(ProtocolError::EmptyMessage);
            }
            if payload_len > CHUNK_SIZE || payload_len > chunk_buf.len() {
                return Err(ProtocolError::MessageTooLarge {
                    size: payload_len,
                    max: CHUNK_SIZE,
                });
            }

            reader.read_exact(&mut chunk_buf[..payload_len]).await?;
            Ok(WireFrameRef::Chunk(payload_len))
        }
        other => Err(ProtocolError::UnknownFrameTag(other)),
    }
}

/// Membaca satu frame protokol (`WireFrame::Json` atau `WireFrame::Chunk`) dengan batas ketat.
pub async fn read_wire_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<WireFrame, ProtocolError> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let tag = header[0];
    let payload_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;

    match tag {
        FRAME_TAG_JSON => {
            if payload_len == 0 {
                return Err(ProtocolError::EmptyMessage);
            }
            if payload_len > MAX_CONTROL_MESSAGE_BYTES {
                return Err(ProtocolError::MessageTooLarge {
                    size: payload_len,
                    max: MAX_CONTROL_MESSAGE_BYTES,
                });
            }

            let mut payload = vec![0u8; payload_len];
            reader.read_exact(&mut payload).await?;
            let message: ProtocolMessage = serde_json::from_slice(&payload)?;
            validate_message(&message)?;
            Ok(WireFrame::Json(message))
        }
        FRAME_TAG_CHUNK => {
            if payload_len == 0 {
                return Err(ProtocolError::EmptyMessage);
            }
            if payload_len > CHUNK_SIZE {
                return Err(ProtocolError::MessageTooLarge {
                    size: payload_len,
                    max: CHUNK_SIZE,
                });
            }

            let mut payload = vec![0u8; payload_len];
            reader.read_exact(&mut payload).await?;
            Ok(WireFrame::Chunk(payload))
        }
        other => Err(ProtocolError::UnknownFrameTag(other)),
    }
}

/// Membaca tepat satu pesan kontrol JSON (menolak jika frame yang datang adalah chunk biner).
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ProtocolMessage, ProtocolError> {
    match read_wire_frame(reader).await? {
        WireFrame::Json(msg) => Ok(msg),
        WireFrame::Chunk(_) => Err(ProtocolError::InvalidField {
            field: "frame_tag",
            detail: "expected JSON control message, received binary chunk".to_string(),
        }),
    }
}
