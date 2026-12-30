package com.ferrash.app.transfer

import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.domain.TransferDirection
import com.ferrash.app.domain.TransferStatus
import com.ferrash.app.network.FerrashConnection
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.ProtocolMessage
import com.ferrash.app.network.TlsIdentity
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.network.TransferFileMeta
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.net.SocketTimeoutException
import java.security.MessageDigest

/** Parameter lengkap satu sesi pengiriman file. */
data class SendTransferRequest(
    val transferId: String,
    val targetHost: String,
    val targetPort: Int,
    val targetName: String,
    val expectedFingerprint: String?,
    val files: List<TransferFileSource>,
    val local: LocalIdentity,
    val clientIdentity: TlsIdentity? = null
)

/**
 * Engine pengiriman file v1 streaming 64 KB di atas TLS 1.3 + SHA-256.
 * Menggunakan buffer 256 KB, penulisan frame coalesced tanpa alokasi per-chunk,
 * validasi `fileIndex` pada `FileVerified`, dan graceful TLS shutdown (V1-07, V1-10, V1-14).
 */
object TransferSender {
    private const val STREAM_BUFFER_SIZE = 256 * 1024

    suspend fun runSendTransfer(
        req: SendTransferRequest,
        cancelHandle: TransferCancelHandle,
        onEvent: (TransferEvent) -> Unit
    ) = withContext(Dispatchers.IO) {
        val fileNames = req.files.map { it.name }
        val summaryName = summarizeFileNames(fileNames)
        val totalFiles = req.files.size

        if (req.files.isEmpty()) {
            emitFailed(onEvent, req, summaryName, 0L, "Tidak ada file yang dipilih.")
            return@withContext
        }

        val metas = ArrayList<TransferFileMeta>(totalFiles)
        var totalBytes = 0L
        for (source in req.files) {
            if (!ProtocolConstants.isSafeFileName(source.name)) {
                emitFailed(
                    onEvent, req, summaryName, totalBytes,
                    "Nama file '${source.name}' tidak valid untuk dikirim."
                )
                return@withContext
            }
            val size = source.sizeBytes
            if (size < 0L) {
                emitFailed(onEvent, req, summaryName, totalBytes, "Ukuran file '${source.name}' tidak valid.")
                return@withContext
            }
            totalBytes += size
            metas.add(
                TransferFileMeta(
                    name = source.name,
                    sizeBytes = size,
                    relativePath = source.relativePath
                )
            )
        }

        // 1. Connecting (TCP + TLS 1.3)
        onEvent(
            TransferEvent.Progress(
                TransferProgressUpdate(
                    transferId = req.transferId,
                    direction = TransferDirection.SENT,
                    peerName = req.targetName,
                    currentFileName = summaryName,
                    currentFileIndex = 0,
                    totalFiles = totalFiles,
                    transferredBytes = 0L,
                    totalBytes = totalBytes,
                    speedMbPerSec = 0f,
                    etaSeconds = null,
                    status = TransferStatus.CONNECTING,
                    detailMessage = "Membuka koneksi TLS 1.3 ke ${req.targetName}..."
                )
            )
        )

        if (cancelHandle.cancelled.get()) {
            emitCancelled(onEvent, req, summaryName, totalBytes, "Dibatalkan sebelum terhubung.")
            return@withContext
        }

        val tlsConn = try {
            FerrashTls.connectTls(
                host = req.targetHost,
                port = req.targetPort,
                connectTimeoutMs = FerrashConnection.CONNECT_TIMEOUT_MS,
                handshakeTimeoutMs = FerrashConnection.HANDSHAKE_TIMEOUT_MS,
                expectedFingerprint = req.expectedFingerprint,
                clientIdentity = req.clientIdentity
            )
        } catch (e: Exception) {
            if (cancelHandle.cancelled.get()) {
                emitCancelled(onEvent, req, summaryName, totalBytes, "Transfer dibatalkan.")
            } else {
                emitFailed(
                    onEvent, req, summaryName, totalBytes,
                    "Tidak dapat terhubung ke ${req.targetHost}:${req.targetPort}: ${e.message}"
                )
            }
            return@withContext
        }

        val tlsSocket = tlsConn.socket
        cancelHandle.attachSocket(tlsSocket)

        try {
            val input = DataInputStream(BufferedInputStream(tlsSocket.inputStream, STREAM_BUFFER_SIZE))
            val output = BufferedOutputStream(tlsSocket.outputStream, STREAM_BUFFER_SIZE)

            // 2. Kirim TransferOffer & tunggu keputusan eksplisit penerima
            tlsSocket.soTimeout = FerrashConnection.HANDSHAKE_TIMEOUT_MS
            val offer = ProtocolMessage.TransferOffer(
                transferId = req.transferId,
                senderId = req.local.deviceId,
                senderName = req.local.deviceName,
                senderType = req.local.deviceType,
                protocolVersion = ProtocolConstants.PROTOCOL_VERSION,
                senderFingerprint = req.local.certFingerprint.takeIf { it.isNotBlank() },
                files = metas
            )
            FerrashProtocol.writeJsonFrame(output, offer)

            onEvent(
                TransferEvent.Progress(
                    TransferProgressUpdate(
                        transferId = req.transferId,
                        direction = TransferDirection.SENT,
                        peerName = req.targetName,
                        currentFileName = summaryName,
                        currentFileIndex = 0,
                        totalFiles = totalFiles,
                        transferredBytes = 0L,
                        totalBytes = totalBytes,
                        speedMbPerSec = 0f,
                        etaSeconds = null,
                        status = TransferStatus.WAITING,
                        detailMessage = "Menunggu persetujuan dari ${req.targetName}..."
                    )
                )
            )

            tlsSocket.soTimeout = APPROVAL_WAIT_TIMEOUT_MS.toInt()
            val decision = try {
                FerrashProtocol.readJsonFrame(input)
            } catch (_: SocketTimeoutException) {
                emitFailed(onEvent, req, summaryName, totalBytes, "Penerima tidak merespons tepat waktu.")
                return@withContext
            } catch (e: Exception) {
                if (cancelHandle.cancelled.get()) {
                    emitCancelled(onEvent, req, summaryName, totalBytes, "Dibatalkan oleh pengirim.")
                } else {
                    emitFailed(onEvent, req, summaryName, totalBytes, "Koneksi terputus sebelum disetujui: ${e.message}")
                }
                return@withContext
            }

            when (decision) {
                is ProtocolMessage.TransferDecision -> {
                    if (!decision.accepted) {
                        emitCancelled(
                            onEvent, req, summaryName, totalBytes,
                            decision.reason ?: "Transfer ditolak oleh ${req.targetName}."
                        )
                        return@withContext
                    }
                }
                is ProtocolMessage.TransferCancel -> {
                    emitCancelled(onEvent, req, summaryName, totalBytes, decision.reason)
                    return@withContext
                }
                is ProtocolMessage.Error -> {
                    emitFailed(onEvent, req, summaryName, totalBytes, decision.message)
                    return@withContext
                }
                else -> {
                    emitFailed(onEvent, req, summaryName, totalBytes, "Respon tak terduga dari penerima.")
                    return@withContext
                }
            }

            // 3. Streaming file satu per satu (single coalesced buffer: 5B header + 64KB chunk, zero per-chunk alloc)
            tlsSocket.soTimeout = STREAM_IO_TIMEOUT_MS
            val tracker = SpeedTracker()
            val coalescedBuf = ByteArray(5 + ProtocolConstants.CHUNK_SIZE_BYTES)
            var overallSent = 0L

            for (idx in req.files.indices) {
                val source = req.files[idx]
                val meta = metas[idx]

                if (cancelHandle.cancelled.get()) {
                    sendCancelSafely(output, req.transferId, "Transfer cancelled by sender.")
                    emitCancelled(onEvent, req, summaryName, totalBytes, "Transfer dibatalkan oleh pengirim.")
                    return@withContext
                }

                FerrashProtocol.writeJsonFrame(
                    output,
                    ProtocolMessage.FileStart(
                        transferId = req.transferId,
                        fileIndex = idx,
                        fileName = meta.name,
                        sizeBytes = meta.sizeBytes
                    )
                )

                val (initSpeed, initEta) = tracker.metrics(overallSent, totalBytes)
                onEvent(
                    TransferEvent.Progress(
                        TransferProgressUpdate(
                            transferId = req.transferId,
                            direction = TransferDirection.SENT,
                            peerName = req.targetName,
                            currentFileName = meta.name,
                            currentFileIndex = idx + 1,
                            totalFiles = totalFiles,
                            transferredBytes = overallSent,
                            totalBytes = totalBytes,
                            speedMbPerSec = initSpeed,
                            etaSeconds = initEta,
                            status = TransferStatus.TRANSFERRING,
                            detailMessage = "Mengirim file ${idx + 1} dari $totalFiles..."
                        )
                    )
                )

                val sha256 = MessageDigest.getInstance("SHA-256")
                BufferedInputStream(source.openInputStream(), STREAM_BUFFER_SIZE).use { fileIn ->
                    while (true) {
                        if (cancelHandle.cancelled.get()) {
                            sendCancelSafely(output, req.transferId, "Transfer cancelled by sender.")
                            emitCancelled(onEvent, req, summaryName, totalBytes, "Transfer dibatalkan oleh pengirim.")
                            return@withContext
                        }
                        val read = fileIn.read(coalescedBuf, 5, ProtocolConstants.CHUNK_SIZE_BYTES)
                        if (read <= 0) break

                        sha256.update(coalescedBuf, 5, read)
                        FerrashProtocol.writeChunkFrameCoalesced(output, coalescedBuf, read)
                        overallSent += read

                        if (tracker.shouldEmit()) {
                            val (speed, eta) = tracker.metrics(overallSent, totalBytes)
                            onEvent(
                                TransferEvent.Progress(
                                    TransferProgressUpdate(
                                        transferId = req.transferId,
                                        direction = TransferDirection.SENT,
                                        peerName = req.targetName,
                                        currentFileName = meta.name,
                                        currentFileIndex = idx + 1,
                                        totalFiles = totalFiles,
                                        transferredBytes = overallSent,
                                        totalBytes = totalBytes,
                                        speedMbPerSec = speed,
                                        etaSeconds = eta,
                                        status = TransferStatus.TRANSFERRING,
                                        detailMessage = "Mengirim file ${idx + 1} dari $totalFiles..."
                                    )
                                )
                            )
                        }
                    }
                }

                // Kirim FileDone + SHA-256, lalu tunggu FileVerified dari penerima
                val shaHex = digestToHexLower(sha256.digest())
                val (verifySpeed, _) = tracker.metrics(overallSent, totalBytes)
                onEvent(
                    TransferEvent.Progress(
                        TransferProgressUpdate(
                            transferId = req.transferId,
                            direction = TransferDirection.SENT,
                            peerName = req.targetName,
                            currentFileName = meta.name,
                            currentFileIndex = idx + 1,
                            totalFiles = totalFiles,
                            transferredBytes = overallSent,
                            totalBytes = totalBytes,
                            speedMbPerSec = verifySpeed,
                            etaSeconds = 0L,
                            status = TransferStatus.VERIFYING,
                            detailMessage = "Memverifikasi SHA-256 untuk '${meta.name}'..."
                        )
                    )
                )

                FerrashProtocol.writeJsonFrame(
                    output,
                    ProtocolMessage.FileDone(
                        transferId = req.transferId,
                        fileIndex = idx,
                        sha256 = shaHex
                    )
                )

                when (val verifyReply = FerrashProtocol.readJsonFrame(input)) {
                    is ProtocolMessage.FileVerified -> {
                        if (verifyReply.fileIndex != idx || verifyReply.transferId != req.transferId) {
                            emitFailed(onEvent, req, summaryName, totalBytes, "FileVerified index mismatch.")
                            return@withContext
                        }
                        if (!verifyReply.ok) {
                            emitFailed(
                                onEvent, req, summaryName, totalBytes,
                                verifyReply.message ?: "Verifikasi SHA-256 gagal di penerima untuk '${meta.name}'."
                            )
                            return@withContext
                        }
                    }
                    is ProtocolMessage.TransferCancel -> {
                        emitCancelled(onEvent, req, summaryName, totalBytes, verifyReply.reason)
                        return@withContext
                    }
                    else -> {
                        emitFailed(onEvent, req, summaryName, totalBytes, "Respon verifikasi tidak valid dari penerima.")
                        return@withContext
                    }
                }
            }

            // 4. Seluruh file terkirim & terverifikasi SHA-256
            runCatching {
                FerrashProtocol.writeJsonFrame(
                    output,
                    ProtocolMessage.TransferComplete(req.transferId)
                )
            }

            onEvent(
                TransferEvent.Completed(
                    transferId = req.transferId,
                    direction = TransferDirection.SENT,
                    peerName = req.targetName,
                    summaryName = summaryName,
                    totalBytes = totalBytes,
                    savedLabels = emptyList()
                )
            )
        } catch (e: Exception) {
            if (cancelHandle.cancelled.get()) {
                emitCancelled(onEvent, req, summaryName, totalBytes, "Transfer dibatalkan oleh pengirim.")
            } else {
                emitFailed(
                    onEvent, req, summaryName, totalBytes,
                    "Koneksi terputus saat mengirim: ${e.message ?: "I/O error"}"
                )
            }
        } finally {
            FerrashTls.closeGracefully(tlsSocket)
        }
    }

    private fun sendCancelSafely(output: BufferedOutputStream, transferId: String, reason: String) {
        runCatching {
            FerrashProtocol.writeJsonFrame(
                output,
                ProtocolMessage.TransferCancel(transferId = transferId, reason = reason)
            )
        }
    }

    private fun emitCancelled(
        onEvent: (TransferEvent) -> Unit,
        req: SendTransferRequest,
        summaryName: String,
        totalBytes: Long,
        reason: String
    ) {
        onEvent(
            TransferEvent.Cancelled(
                transferId = req.transferId,
                direction = TransferDirection.SENT,
                peerName = req.targetName,
                summaryName = summaryName,
                totalBytes = totalBytes,
                reason = reason
            )
        )
    }

    private fun emitFailed(
        onEvent: (TransferEvent) -> Unit,
        req: SendTransferRequest,
        summaryName: String,
        totalBytes: Long,
        error: String
    ) {
        onEvent(
            TransferEvent.Failed(
                transferId = req.transferId,
                direction = TransferDirection.SENT,
                peerName = req.targetName,
                summaryName = summaryName,
                totalBytes = totalBytes,
                error = error
            )
        )
    }
}
