package com.ferrash.app.domain

import androidx.compose.runtime.Immutable

/** Tahapan status satu transfer file (mencakup siklus Resume Transfer penuh, selaras dengan Windows). */
enum class TransferStatus(val label: String) {
    WAITING("Menunggu persetujuan"),
    CONNECTING("Menyiapkan"),
    TRANSFERRING("Mengirim file"),
    PAUSED("Dijeda"),
    INTERRUPTED("Transfer terputus"),
    RESUMING("Melanjutkan transfer"),
    VERIFYING("Memeriksa file"),
    COMPLETED("Selesai"),
    FAILED("Gagal"),
    CANCELLED("Dibatalkan");

    val isActive: Boolean
        get() = this == WAITING || this == CONNECTING || this == TRANSFERRING || this == RESUMING || this == VERIFYING

    val isInterrupted: Boolean
        get() = this == INTERRUPTED || this == PAUSED

    fun labelForDirection(direction: TransferDirection): String = when (this) {
        CONNECTING -> if (direction == TransferDirection.SENT) "Menyiapkan pengiriman" else "Menyiapkan penerimaan"
        TRANSFERRING -> if (direction == TransferDirection.SENT) "Mengirim file" else "Menerima file"
        else -> label
    }
}

/** Arah transfer file. */
enum class TransferDirection(val label: String) {
    SENT("Terkirim"),
    RECEIVED("Diterima")
}

/** Pilihan filter di halaman History. */
enum class HistoryFilter(val label: String) {
    ALL("Semua"),
    SENT("Terkirim"),
    RECEIVED("Diterima"),
    FAILED("Gagal");

    fun matches(record: TransferRecord): Boolean {
        return when (this) {
            ALL -> true
            SENT -> record.direction == TransferDirection.SENT
            RECEIVED -> record.direction == TransferDirection.RECEIVED
            FAILED -> record.status == TransferStatus.FAILED || record.status == TransferStatus.CANCELLED
        }
    }
}

/** Kebijakan penanganan saat nama file yang diterima sudah ada di penyimpanan. */
enum class ConflictResolution(
    val label: String,
    val description: String
) {
    RENAME("Simpan keduanya", "Simpan file baru dengan akhiran angka tanpa menimpa file lama."),
    REPLACE("Ganti file lama", "Timpa file lama hanya setelah Anda menyetujui."),
    CANCEL("Batalkan", "Batalkan penerimaan jika nama file sudah ada.")
}

/** File yang dipilih untuk dikirim melalui Android Storage Access Framework (SAF). */
@Immutable
data class SelectedFile(
    val id: String,
    val name: String,
    val sizeBytes: Long,
    val mimeType: String? = null,
    val contentUri: String? = null,
    val relativePath: String? = null
)

/** Satu item metadata file di dalam permintaan transfer masuk. */
@Immutable
data class IncomingFileItem(
    val name: String,
    val sizeBytes: Long
)

/** Permintaan transfer masuk yang menunggu persetujuan eksplisit pengguna (Accept / Reject). */
@Immutable
data class IncomingTransferRequest(
    val id: String,
    val senderId: String = "",
    val senderName: String,
    val senderType: DeviceType,
    val senderIp: String,
    val senderFingerprintShort: String,
    /** Fingerprint SHA-256 penuh yang HANYA diisi bila diverifikasi kriptografis lewat TLS client cert. */
    val authenticatedFingerprint: String? = null,
    val files: List<IncomingFileItem>,
    val conflictingFiles: List<String> = emptyList(),
    val selectedConflictResolution: ConflictResolution = ConflictResolution.RENAME,
    val trustSender: Boolean = false
) {
    val totalBytes: Long
        get() = files.fold(0L) { acc, item ->
            val sz = item.sizeBytes.coerceAtLeast(0L)
            if (Long.MAX_VALUE - acc < sz) Long.MAX_VALUE else acc + sz
        }

    val fileCount: Int
        get() = files.size

    val hasConflicts: Boolean
        get() = conflictingFiles.isNotEmpty()

    val isSenderAuthenticated: Boolean
        get() = !authenticatedFingerprint.isNullOrBlank() && authenticatedFingerprint.length == 64

    val summaryName: String
        get() = when {
            files.isEmpty() -> "Tidak ada file"
            files.size == 1 -> files.first().name
            else -> "${files.first().name} (+${files.size - 1} lainnya)"
        }
}

/** State transfer yang sedang berlangsung (mengirim atau menerima). */
@Immutable
data class ActiveTransfer(
    val transferId: String,
    val direction: TransferDirection,
    val fileName: String,
    val currentFileIndex: Int,
    val totalFiles: Int,
    val peerName: String,
    val totalBytes: Long,
    val transferredBytes: Long,
    val speedMbPerSec: Float,
    val etaSeconds: Long?,
    val status: TransferStatus,
    val detailMessage: String? = null,
    val canResume: Boolean = false
) {
    val progressFraction: Float
        get() {
            if (totalBytes <= 0L) {
                return if (status == TransferStatus.COMPLETED) 1f else 0f
            }
            return (transferredBytes.toDouble() / totalBytes.toDouble())
                .coerceIn(0.0, 1.0)
                .toFloat()
        }
}

/** Satu catatan riwayat transfer di halaman History. */
@Immutable
data class TransferRecord(
    val id: String,
    val fileName: String,
    val peerName: String,
    val direction: TransferDirection,
    val timestampLabel: String,
    val sizeBytes: Long,
    val status: TransferStatus
)
