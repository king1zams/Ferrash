use crate::models::device::DeviceType;
use crate::storage::file_manager::ConflictResolution;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// File yang dipilih pengguna dari disk (lewat file picker, folder picker, atau drag-and-drop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedFile {
    pub path: PathBuf,
    pub name: String,
    pub size_bytes: u64,
    pub relative_path: Option<String>,
}

impl SelectedFile {
    /// Membuat `SelectedFile` dari path file lokal dengan membaca ukurannya secara aman.
    pub fn from_path(path: PathBuf) -> Self {
        Self::from_path_with_relative(path, None)
    }

    /// Membuat `SelectedFile` beserta path relatif (untuk file di dalam folder).
    pub fn from_path_with_relative(path: PathBuf, relative_path: Option<String>) -> Self {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unnamed-file".to_string());

        let size_bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);

        Self {
            path,
            name,
            size_bytes,
            relative_path,
        }
    }
}

/// Status tahapan proses transfer file (mencakup siklus Resume Transfer penuh).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Waiting,
    Connecting,
    Transferring,
    Paused,
    Interrupted,
    Resuming,
    Verifying,
    Completed,
    Failed,
    Cancelled,
}

impl TransferStatus {
    pub fn label(self) -> &'static str {
        match self {
            TransferStatus::Waiting => "Menunggu persetujuan",
            TransferStatus::Connecting => "Menghubungkan",
            TransferStatus::Transferring => "Memproses",
            TransferStatus::Paused => "Dijeda",
            TransferStatus::Interrupted => "Transfer terputus",
            TransferStatus::Resuming => "Melanjutkan transfer",
            TransferStatus::Verifying => "Memeriksa file",
            TransferStatus::Completed => "Selesai",
            TransferStatus::Failed => "Gagal",
            TransferStatus::Cancelled => "Dibatalkan",
        }
    }

    pub fn label_for_direction(self, direction: TransferDirection) -> &'static str {
        match (self, direction) {
            (TransferStatus::Transferring, TransferDirection::Sent) => "Mengirim file",
            (TransferStatus::Transferring, TransferDirection::Received) => "Menerima file",
            (TransferStatus::Connecting, TransferDirection::Sent) => "Menyiapkan pengiriman",
            (TransferStatus::Connecting, TransferDirection::Received) => "Menyiapkan penerimaan",
            _ => self.label(),
        }
    }

    pub fn is_active(self) -> bool {
        matches!(
            self,
            TransferStatus::Waiting
                | TransferStatus::Connecting
                | TransferStatus::Transferring
                | TransferStatus::Resuming
                | TransferStatus::Verifying
        )
    }

    pub fn is_interrupted(self) -> bool {
        matches!(self, TransferStatus::Interrupted | TransferStatus::Paused)
    }
}

/// Arah transfer pada catatan riwayat dan monitor aktif.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Sent,
    Received,
}

impl TransferDirection {
    pub fn label(self) -> &'static str {
        match self {
            TransferDirection::Sent => "Terkirim",
            TransferDirection::Received => "Diterima",
        }
    }
}

/// Filter tampilan pada halaman History.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryFilter {
    All,
    Sent,
    Received,
    Failed,
}

impl HistoryFilter {
    pub fn label(self) -> &'static str {
        match self {
            HistoryFilter::All => "Semua",
            HistoryFilter::Sent => "Terkirim",
            HistoryFilter::Received => "Diterima",
            HistoryFilter::Failed => "Gagal",
        }
    }

    pub fn matches(self, record: &TransferRecord) -> bool {
        match self {
            HistoryFilter::All => true,
            HistoryFilter::Sent => record.direction == TransferDirection::Sent,
            HistoryFilter::Received => record.direction == TransferDirection::Received,
            HistoryFilter::Failed => {
                matches!(
                    record.status,
                    TransferStatus::Failed | TransferStatus::Cancelled
                )
            }
        }
    }
}

/// Satu baris catatan di halaman History.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRecord {
    pub id: String,
    pub file_name: String,
    pub peer_name: String,
    pub direction: TransferDirection,
    pub timestamp: String,
    pub size_bytes: u64,
    pub status: TransferStatus,
}

/// State transfer yang sedang aktif (mengirim atau menerima) untuk ditampilkan di UI.
#[derive(Debug, Clone)]
pub struct ActiveTransfer {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub file_name: String,
    pub total_files: usize,
    pub current_file_index: usize,
    pub peer_name: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub speed_mb_s: f32,
    pub eta_seconds: Option<u64>,
    pub status: TransferStatus,
    pub detail_message: Option<String>,
    /// True when a validated persisted resume token exists and transfer can resume from offset.
    pub can_resume: bool,
}

impl ActiveTransfer {
    /// Menghitung progress transfer dalam rentang `0.0..=1.0`.
    pub fn progress_fraction(&self) -> f32 {
        if self.total_bytes == 0 {
            return if self.status == TransferStatus::Completed {
                1.0
            } else {
                0.0
            };
        }
        (self.transferred_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
    }
}

/// Informasi permintaan file masuk untuk ditampilkan pada halaman Receive & dialog persetujuan.
#[derive(Debug, Clone)]
pub struct IncomingTransferRequest {
    pub id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub sender_type: DeviceType,
    pub sender_ip: String,
    /// Kode verifikasi singkat `XXXX-XXXX` untuk ditampilkan ke pengguna.
    pub sender_fingerprint: String,
    /// Fingerprint SHA-256 penuh yang HANYA diisi bila diverifikasi kriptografis lewat TLS client cert.
    pub authenticated_fingerprint: Option<String>,
    pub files: Vec<(String, u64)>,
    /// Daftar nama file yang sudah ada di folder penyimpanan saat ini.
    pub conflicting_files: Vec<String>,
    /// Pilihan penanganan duplikat yang sedang dipilih pengguna di dialog.
    pub selected_conflict_resolution: ConflictResolution,
    /// Checkbox eksplisit "Percayai perangkat ini" (default false).
    pub trust_sender: bool,
}

impl IncomingTransferRequest {
    pub fn total_bytes(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |acc, (_, size)| acc.saturating_add(*size))
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn has_conflicts(&self) -> bool {
        !self.conflicting_files.is_empty()
    }

    /// True bila identitas pengirim terbukti secara kriptografis lewat TLS client cert.
    pub fn is_sender_authenticated(&self) -> bool {
        self.authenticated_fingerprint
            .as_deref()
            .is_some_and(|fp| fp.len() == 64)
    }

    /// Ringkasan nama file utama untuk tampilan baris tunggal yang kompak.
    pub fn summary_name(&self) -> String {
        match self.files.first() {
            Some((first, _)) if self.files.len() == 1 => first.clone(),
            Some((first, _)) => format!("{first} (+{} lainnya)", self.files.len() - 1),
            None => "Tidak ada file".to_string(),
        }
    }
}

/// Mengubah jumlah byte menjadi teks ukuran yang mudah dibaca (B, KB, MB, GB).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;

    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Mengubah estimasi detik menjadi teks durasi singkat (contoh: `1m 15s`).
pub fn format_eta(seconds: u64) -> String {
    if seconds >= 60 {
        let mins = seconds / 60;
        let secs = seconds % 60;
        format!("{mins}m {secs}s")
    } else {
        format!("{seconds}s")
    }
}

/// Data contoh riwayat transfer untuk pengujian unit.
pub fn sample_transfer_history() -> Vec<TransferRecord> {
    vec![
        TransferRecord {
            id: "hist-01".to_string(),
            file_name: "Presentasi-Desain-v2.pdf".to_string(),
            peer_name: "Laptop-Kerja".to_string(),
            direction: TransferDirection::Sent,
            timestamp: "Today, 10:24".to_string(),
            size_bytes: 18_450_000,
            status: TransferStatus::Completed,
        },
        TransferRecord {
            id: "hist-02".to_string(),
            file_name: "Foto_Liburan_2026.zip".to_string(),
            peer_name: "Android-Phone".to_string(),
            direction: TransferDirection::Received,
            timestamp: "Today, 09:12".to_string(),
            size_bytes: 245_800_000,
            status: TransferStatus::Completed,
        },
        TransferRecord {
            id: "hist-03".to_string(),
            file_name: "Video-Demo-4K.mp4".to_string(),
            peer_name: "PC-Ruang-Tamu".to_string(),
            direction: TransferDirection::Sent,
            timestamp: "Yesterday, 21:05".to_string(),
            size_bytes: 1_280_000_000,
            status: TransferStatus::Failed,
        },
    ]
}

/// Data contoh permintaan file masuk untuk pengujian unit.
pub fn sample_incoming_request() -> IncomingTransferRequest {
    IncomingTransferRequest {
        id: "req-preview-01".to_string(),
        sender_id: "android-preview-01".to_string(),
        sender_name: "Android-Phone".to_string(),
        sender_type: DeviceType::Android,
        sender_ip: "192.168.1.35".to_string(),
        sender_fingerprint: "A4F2-91C8".to_string(),
        authenticated_fingerprint: None,
        files: vec![
            ("IMG_20261228_0930.jpg".to_string(), 4_250_000),
            ("Catatan_Meeting.pdf".to_string(), 1_840_000),
        ],
        conflicting_files: Vec::new(),
        selected_conflict_resolution: ConflictResolution::Rename,
        trust_sender: false,
    }
}
