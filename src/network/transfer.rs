//! Tipe bersama dan helper penghitung kecepatan/ETA untuk File Transfer Engine.

use crate::models::transfer::{IncomingTransferRequest, TransferDirection, TransferStatus};
use crate::storage::file_manager::ConflictResolution;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Interval minimal pengiriman update progress ke GUI agar UI tetap 60fps & hemat CPU.
pub const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(80);

/// Keputusan eksplisit dari pengguna penerima atas satu `TransferOffer`.
#[derive(Debug, Clone)]
pub struct IncomingApproval {
    pub accepted: bool,
    pub conflict_resolution: ConflictResolution,
    pub save_dir: PathBuf,
    pub reason: Option<String>,
}

/// Permintaan transfer masuk beserta channel `oneshot` untuk mengirimkan keputusan Accept/Reject.
pub struct IncomingOfferHandle {
    pub request: IncomingTransferRequest,
    pub decision_tx: oneshot::Sender<IncomingApproval>,
}

/// Snapshot progress real-time satu transfer aktif (baik Send maupun Receive).
#[derive(Debug, Clone)]
pub struct TransferProgressUpdate {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub peer_name: String,
    pub current_file_name: String,
    pub current_file_index: usize,
    pub total_files: usize,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub speed_mb_s: f32,
    pub eta_seconds: Option<u64>,
    pub status: TransferStatus,
    pub detail_message: Option<String>,
}

/// Event transfer file yang dikirim dari background Tokio tasks ke UI thread.
pub enum TransferEvent {
    /// Perangkat lain mengirim `TransferOffer` dan menunggu persetujuan eksplisit pengguna.
    IncomingOffer(IncomingOfferHandle),
    /// Pembaruan status & progress real-time selama transfer berjalan.
    Progress(TransferProgressUpdate),
    /// Seluruh file dalam transfer selesai dan lolos verifikasi SHA-256.
    Completed {
        transfer_id: String,
        direction: TransferDirection,
        peer_name: String,
        summary_name: String,
        total_bytes: u64,
        saved_paths: Vec<PathBuf>,
    },
    /// Transfer dibatalkan secara bersih oleh pengirim atau penerima.
    Cancelled {
        transfer_id: String,
        direction: TransferDirection,
        peer_name: String,
        summary_name: String,
        total_bytes: u64,
        reason: String,
    },
    /// Transfer terputus di tengah jalan dan dapat dilanjutkan dari offset terakhir yang valid.
    Interrupted {
        transfer_id: String,
        direction: TransferDirection,
        peer_name: String,
        summary_name: String,
        transferred_bytes: u64,
        total_bytes: u64,
        can_resume: bool,
        error: String,
    },
    /// Transfer gagal karena error jaringan, disk, keamanan, atau checksum SHA-256 tidak cocok.
    Failed {
        transfer_id: String,
        direction: TransferDirection,
        peer_name: String,
        summary_name: String,
        total_bytes: u64,
        error: String,
    },
}

/// Penghitung kecepatan (MB/s) dan estimasi waktu tersisa (ETA) berbasis waktu aktual.
pub struct SpeedTracker {
    started_at: Instant,
    last_emit: Instant,
}

impl SpeedTracker {
    pub fn start() -> Self {
        let now = Instant::now();
        Self {
            started_at: now,
            last_emit: now,
        }
    }

    pub fn should_emit(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.last_emit) >= PROGRESS_EMIT_INTERVAL {
            self.last_emit = now;
            true
        } else {
            false
        }
    }

    /// Mengembalikan `(speed_mb_s, eta_seconds)`. ETA hanya ditampilkan bila data kecepatan cukup.
    pub fn metrics(&self, transferred_bytes: u64, total_bytes: u64) -> (f32, Option<u64>) {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        if elapsed < 0.05 || transferred_bytes == 0 {
            return (0.0, None);
        }

        let bytes_per_sec = transferred_bytes as f64 / elapsed;
        let speed_mb_s = (bytes_per_sec / (1024.0 * 1024.0)) as f32;

        let eta = if bytes_per_sec > 1.0 && total_bytes > transferred_bytes {
            let remaining = (total_bytes - transferred_bytes) as f64;
            Some((remaining / bytes_per_sec).ceil() as u64)
        } else if transferred_bytes >= total_bytes {
            Some(0)
        } else {
            None
        };

        (speed_mb_s, eta)
    }
}

/// Mengubah output digest SHA-256 menjadi 64 karakter hex lowercase.
pub fn digest_to_hex(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Meringkas daftar nama file untuk tampilan riwayat & banner.
pub fn summarize_file_names(names: &[String]) -> String {
    match names.first() {
        Some(first) if names.len() == 1 => first.clone(),
        Some(first) => format!("{first} (+{} more)", names.len() - 1),
        None => "No files".to_string(),
    }
}
