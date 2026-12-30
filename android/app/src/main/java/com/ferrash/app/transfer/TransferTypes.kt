package com.ferrash.app.transfer

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.IncomingTransferRequest
import com.ferrash.app.domain.TransferDirection
import com.ferrash.app.domain.TransferStatus
import com.ferrash.app.network.TransferFileMeta
import kotlinx.coroutines.CompletableDeferred
import java.util.Locale

/** Interval minimum update progres ke UI agar scrolling tetap 60–120 fps saat transfer berjalan. */
const val PROGRESS_EMIT_INTERVAL_MS = 120L

/** Batas waktu menunggu keputusan pengguna (Accept / Reject), sinkron dengan Windows (120 detik). */
const val APPROVAL_WAIT_TIMEOUT_MS = 120_000L

/** Timeout baca/tulis satu frame atau chunk saat transfer berlangsung (15 detik). */
const val STREAM_IO_TIMEOUT_MS = 15_000

/** Payload offer masuk yang sudah divalidasi oleh TLS listener. */
data class IncomingOfferPayload(
    val transferId: String,
    val senderId: String = "",
    val senderName: String,
    val senderType: DeviceType,
    val senderIp: String,
    val senderFingerprint: String?,
    val authenticatedFingerprint: String? = null,
    val files: List<TransferFileMeta>
)

/** Keputusan eksplisit pengguna penerima atas satu TransferOffer. */
data class IncomingApproval(
    val accepted: Boolean,
    val conflictResolution: ConflictResolution = ConflictResolution.RENAME,
    val reason: String? = null
)

/** Permintaan transfer masuk beserta Deferred untuk mengirimkan keputusan Accept/Reject ke receiver. */
class IncomingOfferHandle(
    val request: IncomingTransferRequest,
    val decision: CompletableDeferred<IncomingApproval>
)

/** Snapshot progres real-time satu transfer aktif. */
data class TransferProgressUpdate(
    val transferId: String,
    val direction: TransferDirection,
    val peerName: String,
    val currentFileName: String,
    val currentFileIndex: Int,
    val totalFiles: Int,
    val transferredBytes: Long,
    val totalBytes: Long,
    val speedMbPerSec: Float,
    val etaSeconds: Long?,
    val status: TransferStatus,
    val detailMessage: String? = null
)

/** Event siklus transfer dari engine background ke ViewModel. */
sealed class TransferEvent {
    data class IncomingOffer(val handle: IncomingOfferHandle) : TransferEvent()
    data class Progress(val update: TransferProgressUpdate) : TransferEvent()
    data class Completed(
        val transferId: String,
        val direction: TransferDirection,
        val peerName: String,
        val summaryName: String,
        val totalBytes: Long,
        val savedLabels: List<String>
    ) : TransferEvent()

    data class Cancelled(
        val transferId: String,
        val direction: TransferDirection,
        val peerName: String,
        val summaryName: String,
        val totalBytes: Long,
        val reason: String
    ) : TransferEvent()

    data class Interrupted(
        val transferId: String,
        val direction: TransferDirection,
        val peerName: String,
        val summaryName: String,
        val transferredBytes: Long,
        val totalBytes: Long,
        val canResume: Boolean,
        val error: String,
        val isPaused: Boolean = false
    ) : TransferEvent()

    data class Failed(
        val transferId: String,
        val direction: TransferDirection,
        val peerName: String,
        val summaryName: String,
        val totalBytes: Long,
        val error: String
    ) : TransferEvent()
}

/** Penghitung kecepatan (MB/s) & ETA dengan throttling emit agar tidak membanjiri UI thread. */
class SpeedTracker(
    private val emitIntervalMs: Long = PROGRESS_EMIT_INTERVAL_MS
) {
    private val startedAtNs: Long = System.nanoTime()
    private var lastEmitNs: Long = startedAtNs

    fun shouldEmit(): Boolean {
        val now = System.nanoTime()
        if ((now - lastEmitNs) >= emitIntervalMs * 1_000_000L) {
            lastEmitNs = now
            return true
        }
        return false
    }

    fun metrics(transferredBytes: Long, totalBytes: Long): Pair<Float, Long?> {
        val elapsedSec = (System.nanoTime() - startedAtNs) / 1_000_000_000.0
        if (elapsedSec < 0.05 || transferredBytes <= 0L) {
            return 0f to null
        }

        val bytesPerSec = transferredBytes.toDouble() / elapsedSec
        val speedMbPerSec = (bytesPerSec / (1024.0 * 1024.0)).toFloat()
        val etaSeconds = when {
            bytesPerSec > 1.0 && totalBytes > transferredBytes ->
                kotlin.math.ceil((totalBytes - transferredBytes) / bytesPerSec).toLong()
            transferredBytes >= totalBytes -> 0L
            else -> null
        }
        return speedMbPerSec to etaSeconds
    }
}

fun digestToHexLower(digest: ByteArray): String {
    val sb = StringBuilder(digest.size * 2)
    for (b in digest) {
        sb.append(String.format(Locale.US, "%02x", b))
    }
    return sb.toString()
}

fun summarizeFileNames(names: List<String>): String = when {
    names.isEmpty() -> "No files"
    names.size == 1 -> names.first()
    else -> "${names.first()} (+${names.size - 1} more)"
}
