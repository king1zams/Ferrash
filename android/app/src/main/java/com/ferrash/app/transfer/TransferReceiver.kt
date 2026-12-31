package com.ferrash.app.transfer

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.IncomingFileItem
import com.ferrash.app.domain.IncomingTransferRequest
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.domain.TransferDirection
import com.ferrash.app.domain.TransferStatus
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashProtocolV2Exception
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.ProtocolMessage
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.network.WireFrame
import com.ferrash.app.settings.TrustCheckResult
import com.ferrash.app.settings.TrustedDevice
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket

/**
 * Engine penerimaan file v1 streaming 64 KB di atas TLS 1.3 + SHA-256.
 *
 * Peningkatan keandalan & keamanan (V1-02, V1-03, V1-06, V1-07, V1-08, V1-09, V1-14):
 * - Melestarikan struktur folder `relative_path` dengan validasi ketat sebelum approval & commit.
 * - Mendukung Auto Accept & pemeriksaan `FingerprintMismatch` langsung di background (`receivePolicy`).
 * - Mendeteksi pembatalan/putus koneksi pengirim selama menunggu persetujuan (V1-08).
 * - Menggunakan direct MediaStore `IS_PENDING = 1 -> 0` bila tersedia tanpa menulis dua kali (V1-09).
 * - Memvalidasi `fileIndex` pada `FileDone` dan melakukan graceful TLS shutdown (V1-07, V1-14).
 */
object TransferReceiver {
    private const val APPROVAL_POLL_SLICE_MS = 200
    const val PROGRESS_WINDOW_MS = 15_000L
    const val MIN_PROGRESS_BYTES_PER_WINDOW = 16L * 1024L

    suspend fun handleIncomingTransfer(
        socket: SSLSocket,
        input: DataInputStream,
        output: BufferedOutputStream,
        offer: IncomingOfferPayload,
        receiveReady: Boolean,
        storage: TransferDestinationStorage,
        cancelHandle: TransferCancelHandle,
        onEvent: (TransferEvent) -> Unit,
        receivePolicy: ReceivePolicy? = null,
        onAutoAccepted: (senderName: String, summaryName: String) -> Unit = { _, _ -> },
        onFingerprintMismatch: (senderName: String) -> Unit = {},
        progressWindowMs: Long = PROGRESS_WINDOW_MS,
        minProgressBytesPerWindow: Long = MIN_PROGRESS_BYTES_PER_WINDOW
    ) = withContext(Dispatchers.IO) {
        val fileNames = offer.files.map { it.name }
        val fileEntries = offer.files.map { it.name to it.relativePath }
        val summaryName = summarizeFileNames(fileNames)
        val totalFiles = offer.files.size

        // Checked total size accumulation (fixes F1 signed Long wrap & disk-check bypass).
        var totalBytes = 0L
        for (meta in offer.files) {
            if (meta.sizeBytes < 0L || meta.sizeBytes > ProtocolConstants.MAX_FILE_SIZE_BYTES ||
                Long.MAX_VALUE - totalBytes < meta.sizeBytes
            ) {
                val reason = "Invalid or overflowing transfer size."
                runCatching {
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.TransferDecision(
                            transferId = offer.transferId,
                            accepted = false,
                            reason = reason
                        )
                    )
                }
                FerrashTls.closeGracefully(socket)
                emitFailed(onEvent, offer, summaryName, 0L, reason)
                return@withContext
            }
            totalBytes += meta.sizeBytes
        }

        val effectiveReady = receivePolicy?.receiveReady ?: receiveReady
        if (!effectiveReady) {
            runCatching {
                FerrashProtocol.writeJsonFrame(
                    output,
                    ProtocolMessage.TransferDecision(
                        transferId = offer.transferId,
                        accepted = false,
                        reason = "Receiver is currently paused."
                    )
                )
            }
            FerrashTls.closeGracefully(socket)
            return@withContext
        }

        // Pre-validate relative paths, 255B components, batch collisions, actual destination PATH_MAX, & storage before approval (V1-03, F12, T3)
        try {
            val collisionErr = ProtocolConstants.validateManifestPathsAndCollisions(
                entries = fileEntries,
                basePathByteLength = storage.destinationBasePathByteLength()
            )
            if (collisionErr != null) {
                throw FerrashProtocolV2Exception(
                    com.ferrash.app.network.FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                    collisionErr
                )
            }
            for (meta in offer.files) {
                parseSafeRelativeSubdirs(meta.name, meta.relativePath)
            }
            storage.checkSufficientStorage(totalBytes)
        } catch (e: FerrashProtocolV2Exception) {
            runCatching {
                FerrashProtocol.writeJsonFrame(
                    output,
                    ProtocolMessage.TransferDecision(
                        transferId = offer.transferId,
                        accepted = false,
                        reason = e.message ?: "Invalid path or insufficient storage."
                    )
                )
            }
            FerrashTls.closeGracefully(socket)
            emitFailed(onEvent, offer, summaryName, totalBytes, e.message ?: "Invalid path or insufficient storage.")
            return@withContext
        }

        // Check trusted-device identity & background Auto Accept if policy is supplied (V1-06)
        val approval: IncomingApproval = if (receivePolicy != null) {
            val trust = TrustedDevice.verifyIdentity(
                receivePolicy.trustedDevices,
                offer.senderId,
                offer.authenticatedFingerprint
            )
            if (trust == TrustCheckResult.FINGERPRINT_MISMATCH) {
                onFingerprintMismatch(offer.senderName)
                runCatching {
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.TransferDecision(
                            transferId = offer.transferId,
                            accepted = false,
                            reason = "Trusted device certificate fingerprint mismatch."
                        )
                    )
                }
                FerrashTls.closeGracefully(socket)
                emitCancelled(onEvent, offer, summaryName, totalBytes, "Trusted device certificate fingerprint mismatch.")
                return@withContext
            }

            if (receivePolicy.autoAcceptEnabled && trust == TrustCheckResult.TRUSTED) {
                onAutoAccepted(offer.senderName, summaryName)
                IncomingApproval(accepted = true, conflictResolution = receivePolicy.defaultConflictResolution)
            } else {
                val awaited = awaitUserApprovalOrSenderCancel(
                    socket = socket,
                    input = input,
                    output = output,
                    offer = offer,
                    fileEntries = fileEntries,
                    summaryName = summaryName,
                    totalBytes = totalBytes,
                    defaultResolution = receivePolicy.defaultConflictResolution,
                    storage = storage,
                    cancelHandle = cancelHandle,
                    onEvent = onEvent
                ) ?: return@withContext
                awaited
            }
        } else {
            val awaited = awaitUserApprovalOrSenderCancel(
                socket = socket,
                input = input,
                output = output,
                offer = offer,
                fileEntries = fileEntries,
                summaryName = summaryName,
                totalBytes = totalBytes,
                defaultResolution = ConflictResolution.RENAME,
                storage = storage,
                cancelHandle = cancelHandle,
                onEvent = onEvent
            ) ?: return@withContext
            awaited
        }

        if (!approval.accepted) {
            val reason = approval.reason ?: "Transfer rejected by receiver."
            runCatching {
                FerrashProtocol.writeJsonFrame(
                    output,
                    ProtocolMessage.TransferDecision(
                        transferId = offer.transferId,
                        accepted = false,
                        reason = reason
                    )
                )
            }
            FerrashTls.closeGracefully(socket)
            emitCancelled(onEvent, offer, summaryName, totalBytes, reason)
            return@withContext
        }

        if (approval.conflictResolution == ConflictResolution.CANCEL) {
            val liveConflicts = storage.findExistingConflictsWithPaths(fileEntries)
            if (liveConflicts.isNotEmpty()) {
                val reason = "Dibatalkan karena '${liveConflicts.first()}' sudah ada di folder tujuan."
                runCatching {
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.TransferDecision(
                            transferId = offer.transferId,
                            accepted = false,
                            reason = reason
                        )
                    )
                }
                FerrashTls.closeGracefully(socket)
                emitCancelled(onEvent, offer, summaryName, totalBytes, reason)
                return@withContext
            }
        }

        // 3. Kirim persetujuan Accept ke pengirim
        socket.soTimeout = STREAM_IO_TIMEOUT_MS
        try {
            FerrashProtocol.writeJsonFrame(
                output,
                ProtocolMessage.TransferDecision(
                    transferId = offer.transferId,
                    accepted = true,
                    reason = null
                )
            )
        } catch (e: Exception) {
            FerrashTls.closeGracefully(socket)
            emitFailed(onEvent, offer, summaryName, totalBytes, "Gagal mengirim persetujuan: ${e.message}")
            return@withContext
        }

        // 4. Terima setiap file secara streaming 64 KB + hitung SHA-256
        val tracker = SpeedTracker()
        val chunkBuf = ByteArray(ProtocolConstants.CHUNK_SIZE_BYTES)
        var overallReceived = 0L
        val savedLabels = ArrayList<String>(totalFiles)

        try {
            for ((expectedIdx, expectedMeta) in offer.files.withIndex()) {
                if (cancelHandle.cancelled.get()) {
                    sendCancelSafely(output, offer.transferId, "Transfer cancelled by receiver.")
                    emitCancelled(onEvent, offer, summaryName, totalBytes, "Transfer dibatalkan oleh penerima.")
                    return@withContext
                }

                val startFrame = when (val frame = FerrashProtocol.readWireFrame(input, chunkBuf)) {
                    is WireFrame.Json -> frame.message
                    is WireFrame.Chunk -> {
                        emitFailed(onEvent, offer, summaryName, totalBytes, "Kesalahan protokol: mengharapkan FileStart.")
                        return@withContext
                    }
                }

                val fileStart = when (startFrame) {
                    is ProtocolMessage.FileStart -> startFrame
                    is ProtocolMessage.TransferCancel -> {
                        emitCancelled(onEvent, offer, summaryName, totalBytes, startFrame.reason)
                        return@withContext
                    }
                    else -> {
                        emitFailed(onEvent, offer, summaryName, totalBytes, "Pesan kontrol tidak cocok saat memulai file.")
                        return@withContext
                    }
                }

                if (fileStart.fileIndex != expectedIdx ||
                    fileStart.fileName != expectedMeta.name ||
                    fileStart.sizeBytes != expectedMeta.sizeBytes
                ) {
                    emitFailed(onEvent, offer, summaryName, totalBytes, "Metadata file tidak cocok dengan penawaran yang disetujui.")
                    return@withContext
                }

                val directTarget = runCatching {
                    storage.openDirectTargetIfSupported(
                        fileStart.fileName,
                        expectedMeta.relativePath,
                        approval.conflictResolution
                    )
                }.getOrNull()
                val tempPart = if (directTarget == null) storage.createTempPart() else null

                val sha256 = MessageDigest.getInstance("SHA-256")
                var fileReceived = 0L
                var expectedSha256 = ""

                val (initSpeed, initEta) = tracker.metrics(overallReceived, totalBytes)
                onEvent(
                    TransferEvent.Progress(
                        TransferProgressUpdate(
                            transferId = offer.transferId,
                            direction = TransferDirection.RECEIVED,
                            peerName = offer.senderName,
                            currentFileName = fileStart.fileName,
                            currentFileIndex = expectedIdx + 1,
                            totalFiles = totalFiles,
                            transferredBytes = overallReceived,
                            totalBytes = totalBytes,
                            speedMbPerSec = initSpeed,
                            etaSeconds = initEta,
                            status = TransferStatus.TRANSFERRING,
                            detailMessage = "Menerima file ${expectedIdx + 1} dari $totalFiles..."
                        )
                    )
                )

                try {
                    val fileOutStream = directTarget?.openOutputStream() ?: tempPart!!.openOutputStream()
                    fileOutStream.use { fileOut ->
                        var progressWindowStartMs = System.currentTimeMillis()
                        var progressWindowBytes = 0L
                        loop@ while (true) {
                            if (cancelHandle.cancelled.get()) {
                                sendCancelSafely(output, offer.transferId, "Transfer cancelled by receiver.")
                                emitCancelled(onEvent, offer, summaryName, totalBytes, "Transfer dibatalkan oleh penerima.")
                                return@withContext
                            }

                            val nowBeforeRead = System.currentTimeMillis()
                            val elapsedMs = nowBeforeRead - progressWindowStartMs
                            if (fileStart.sizeBytes > 0L &&
                                fileReceived < fileStart.sizeBytes &&
                                elapsedMs >= progressWindowMs &&
                                progressWindowBytes < minProgressBytesPerWindow
                            ) {
                                emitFailed(
                                    onEvent, offer, summaryName, totalBytes,
                                    "Transfer stalled: slow-drip progress below minimum rate."
                                )
                                return@withContext
                            }
                            val remainingWindowMs = (progressWindowMs - elapsedMs).coerceAtLeast(1L)
                            socket.soTimeout = remainingWindowMs.coerceAtMost(STREAM_IO_TIMEOUT_MS.toLong()).toInt()

                            val frame = try {
                                FerrashProtocol.readWireFrame(input, chunkBuf)
                            } catch (e: SocketTimeoutException) {
                                val waitedMs = System.currentTimeMillis() - progressWindowStartMs
                                if (fileStart.sizeBytes > 0L &&
                                    fileReceived < fileStart.sizeBytes &&
                                    waitedMs >= progressWindowMs &&
                                    progressWindowBytes < minProgressBytesPerWindow
                                ) {
                                    emitFailed(
                                        onEvent, offer, summaryName, totalBytes,
                                        "Transfer stalled: slow-drip progress below minimum rate."
                                    )
                                    return@withContext
                                }
                                throw e
                            }

                            when (frame) {
                                is WireFrame.Chunk -> {
                                    fileReceived += frame.length
                                    if (fileReceived > fileStart.sizeBytes) {
                                        emitFailed(
                                            onEvent, offer, summaryName, totalBytes,
                                            "Ukuran data melebihi metadata yang dideklarasikan untuk '${fileStart.fileName}'."
                                        )
                                        return@withContext
                                    }
                                    progressWindowBytes += frame.length
                                    val nowAfterChunk = System.currentTimeMillis()
                                    if (progressWindowBytes >= minProgressBytesPerWindow) {
                                        progressWindowStartMs = nowAfterChunk
                                        progressWindowBytes = 0L
                                    } else if (nowAfterChunk - progressWindowStartMs >= progressWindowMs &&
                                        fileReceived < fileStart.sizeBytes
                                    ) {
                                        emitFailed(
                                            onEvent, offer, summaryName, totalBytes,
                                            "Transfer stalled: slow-drip progress below minimum rate."
                                        )
                                        return@withContext
                                    }
                                    sha256.update(chunkBuf, 0, frame.length)
                                    fileOut.write(chunkBuf, 0, frame.length)
                                    overallReceived += frame.length

                                    if (tracker.shouldEmit()) {
                                        val (speed, eta) = tracker.metrics(overallReceived, totalBytes)
                                        onEvent(
                                            TransferEvent.Progress(
                                                TransferProgressUpdate(
                                                    transferId = offer.transferId,
                                                    direction = TransferDirection.RECEIVED,
                                                    peerName = offer.senderName,
                                                    currentFileName = fileStart.fileName,
                                                    currentFileIndex = expectedIdx + 1,
                                                    totalFiles = totalFiles,
                                                    transferredBytes = overallReceived,
                                                    totalBytes = totalBytes,
                                                    speedMbPerSec = speed,
                                                    etaSeconds = eta,
                                                    status = TransferStatus.TRANSFERRING,
                                                    detailMessage = "Menerima file ${expectedIdx + 1} dari $totalFiles..."
                                                )
                                            )
                                        )
                                    }
                                }
                                is WireFrame.Json -> {
                                    when (val msg = frame.message) {
                                        is ProtocolMessage.FileDone -> {
                                            if (msg.fileIndex != expectedIdx || msg.transferId != offer.transferId) {
                                                emitFailed(
                                                    onEvent, offer, summaryName, totalBytes,
                                                    "FileDone index/transfer_id mismatch."
                                                )
                                                return@withContext
                                            }
                                            expectedSha256 = msg.sha256
                                            break@loop
                                        }
                                        is ProtocolMessage.TransferCancel -> {
                                            emitCancelled(onEvent, offer, summaryName, totalBytes, msg.reason)
                                            return@withContext
                                        }
                                        else -> {
                                            emitFailed(onEvent, offer, summaryName, totalBytes, "Pesan kontrol tak terduga saat menerima chunk.")
                                            return@withContext
                                        }
                                    }
                                }
                            }
                        }
                        fileOut.flush()
                    }

                    // 5. Verifikasi ukuran & SHA-256 SEBELUM commit ke file final
                    val (verifySpeed, _) = tracker.metrics(overallReceived, totalBytes)
                    onEvent(
                        TransferEvent.Progress(
                            TransferProgressUpdate(
                                transferId = offer.transferId,
                                direction = TransferDirection.RECEIVED,
                                peerName = offer.senderName,
                                currentFileName = fileStart.fileName,
                                currentFileIndex = expectedIdx + 1,
                                totalFiles = totalFiles,
                                transferredBytes = overallReceived,
                                totalBytes = totalBytes,
                                speedMbPerSec = verifySpeed,
                                etaSeconds = 0L,
                                status = TransferStatus.VERIFYING,
                                detailMessage = "Memverifikasi SHA-256 untuk '${fileStart.fileName}'..."
                            )
                        )
                    )

                    val actualSha256 = digestToHexLower(sha256.digest())
                    if (fileReceived != fileStart.sizeBytes || !actualSha256.equals(expectedSha256, ignoreCase = true)) {
                        val reason = if (fileReceived != fileStart.sizeBytes) {
                            "Transfer tidak lengkap untuk '${fileStart.fileName}': diharapkan ${fileStart.sizeBytes} B, diterima $fileReceived B."
                        } else {
                            "Verifikasi SHA-256 gagal untuk '${fileStart.fileName}'. File sementara dihapus."
                        }
                        runCatching {
                            FerrashProtocol.writeJsonFrame(
                                output,
                                ProtocolMessage.FileVerified(
                                    transferId = offer.transferId,
                                    fileIndex = expectedIdx,
                                    ok = false,
                                    message = reason
                                )
                            )
                        }
                        emitFailed(onEvent, offer, summaryName, totalBytes, reason)
                        return@withContext
                    }

                    // Commit file yang lolos SHA-256 ke tujuan final (melestarikan relative_path - V1-02)
                    val savedLabel = directTarget?.publish() ?: storage.commitTempFile(
                        tempPart = tempPart!!,
                        fileName = fileStart.fileName,
                        resolution = approval.conflictResolution,
                        relativePath = expectedMeta.relativePath
                    )
                    savedLabels.add(savedLabel)

                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.FileVerified(
                            transferId = offer.transferId,
                            fileIndex = expectedIdx,
                            ok = true,
                            message = null
                        )
                    )
                } finally {
                    directTarget?.abort()
                    tempPart?.abort()
                }
            }

            // Tunggu sinyal TransferComplete singkat (opsional)
            runCatching {
                socket.soTimeout = 3_000
                FerrashProtocol.readWireFrame(input, chunkBuf)
            }

            onEvent(
                TransferEvent.Completed(
                    transferId = offer.transferId,
                    direction = TransferDirection.RECEIVED,
                    peerName = offer.senderName,
                    summaryName = summaryName,
                    totalBytes = totalBytes,
                    savedLabels = savedLabels
                )
            )
        } catch (e: Exception) {
            if (cancelHandle.cancelled.get()) {
                emitCancelled(onEvent, offer, summaryName, totalBytes, "Transfer dibatalkan oleh penerima.")
            } else {
                emitFailed(
                    onEvent, offer, summaryName, totalBytes,
                    "Koneksi terputus saat menerima file: ${e.message ?: "I/O error"}"
                )
            }
        } finally {
            FerrashTls.closeGracefully(socket)
        }
    }

    /**
     * Requests explicit user approval while concurrently monitoring the TLS socket for sender
     * `TransferCancel` or early disconnect (fixes V1-08 cleanly).
     */
    private suspend fun awaitUserApprovalOrSenderCancel(
        socket: SSLSocket,
        input: DataInputStream,
        output: BufferedOutputStream,
        offer: IncomingOfferPayload,
        fileEntries: List<Pair<String, String?>>,
        summaryName: String,
        totalBytes: Long,
        defaultResolution: ConflictResolution,
        storage: TransferDestinationStorage,
        cancelHandle: TransferCancelHandle,
        onEvent: (TransferEvent) -> Unit
    ): IncomingApproval? = coroutineScope {
        val conflicts = storage.findExistingConflictsWithPaths(fileEntries)
        // Never display attacker-claimed JSON senderFingerprint as verification code (fixes F4).
        val shortFp = offer.authenticatedFingerprint?.let {
            ProtocolConstants.formatShortFingerprint(it)
        } ?: "UNVERIFIED"

        val uiRequest = IncomingTransferRequest(
            id = offer.transferId,
            senderId = offer.senderId,
            senderName = offer.senderName,
            senderType = offer.senderType,
            senderIp = offer.senderIp,
            senderFingerprintShort = shortFp,
            authenticatedFingerprint = offer.authenticatedFingerprint,
            files = offer.files.map { IncomingFileItem(it.relativePath ?: it.name, it.sizeBytes) },
            conflictingFiles = conflicts,
            selectedConflictResolution = defaultResolution,
            trustSender = false
        )

        val decisionDeferred = CompletableDeferred<IncomingApproval>()
        onEvent(TransferEvent.IncomingOffer(IncomingOfferHandle(uiRequest, decisionDeferred)))

        val remoteCancelReason = AtomicReference<String?>(null)
        val watcher = launch(Dispatchers.IO) {
            while (!decisionDeferred.isCompleted && !cancelHandle.cancelled.get()) {
                try {
                    socket.soTimeout = APPROVAL_POLL_SLICE_MS
                    val firstByte = input.read()
                    if (firstByte == -1) {
                        val reason = "Pengirim memutuskan koneksi sebelum disetujui."
                        remoteCancelReason.compareAndSet(null, reason)
                        decisionDeferred.complete(IncomingApproval(false, reason = reason))
                        break
                    }
                    // Byte 0 arrived: switch to full timeout & read remaining 4-byte length + JSON body.
                    socket.soTimeout = STREAM_IO_TIMEOUT_MS
                    val len = input.readInt()
                    if (firstByte.toByte() == ProtocolConstants.FRAME_TAG_JSON &&
                        len in 1..ProtocolConstants.MAX_CONTROL_MESSAGE_BYTES
                    ) {
                        val payload = ByteArray(len)
                        input.readFully(payload)
                        val msg = FerrashProtocol.decodeFromJson(String(payload, Charsets.UTF_8))
                        val reason = if (msg is ProtocolMessage.TransferCancel) {
                            msg.reason.ifBlank { "Transfer dibatalkan oleh pengirim." }
                        } else {
                            "Pesan tak terduga sebelum persetujuan."
                        }
                        remoteCancelReason.compareAndSet(null, reason)
                        decisionDeferred.complete(IncomingApproval(false, reason = reason))
                    } else {
                        val reason = "Frame tidak valid sebelum persetujuan."
                        remoteCancelReason.compareAndSet(null, reason)
                        decisionDeferred.complete(IncomingApproval(false, reason = reason))
                    }
                    break
                } catch (_: SocketTimeoutException) {
                    // Normal 200ms poll slice; 0 bytes consumed.
                } catch (_: Exception) {
                    if (!decisionDeferred.isCompleted) {
                        val reason = "Pengirim memutuskan koneksi sebelum disetujui."
                        remoteCancelReason.compareAndSet(null, reason)
                        decisionDeferred.complete(IncomingApproval(false, reason = reason))
                    }
                    break
                }
            }
        }

        val approval = withTimeoutOrNull(APPROVAL_WAIT_TIMEOUT_MS) {
            decisionDeferred.await()
        }
        if (approval == null) {
            decisionDeferred.complete(IncomingApproval(false, reason = "Transfer approval timed out."))
        }
        watcher.join()
        socket.soTimeout = STREAM_IO_TIMEOUT_MS

        val senderCancelled = remoteCancelReason.get()
        if (senderCancelled != null) {
            FerrashTls.closeGracefully(socket)
            emitCancelled(onEvent, offer, summaryName, totalBytes, senderCancelled)
            return@coroutineScope null
        }

        if (approval == null) {
            runCatching {
                FerrashProtocol.writeJsonFrame(
                    output,
                    ProtocolMessage.TransferDecision(
                        transferId = offer.transferId,
                        accepted = false,
                        reason = "Transfer approval timed out."
                    )
                )
            }
            FerrashTls.closeGracefully(socket)
            emitCancelled(onEvent, offer, summaryName, totalBytes, "Permintaan transfer kedaluwarsa.")
            return@coroutineScope null
        }
        approval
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
        offer: IncomingOfferPayload,
        summaryName: String,
        totalBytes: Long,
        reason: String
    ) {
        onEvent(
            TransferEvent.Cancelled(
                transferId = offer.transferId,
                direction = TransferDirection.RECEIVED,
                peerName = offer.senderName,
                summaryName = summaryName,
                totalBytes = totalBytes,
                reason = reason
            )
        )
    }

    private fun emitFailed(
        onEvent: (TransferEvent) -> Unit,
        offer: IncomingOfferPayload,
        summaryName: String,
        totalBytes: Long,
        error: String
    ) {
        onEvent(
            TransferEvent.Failed(
                transferId = offer.transferId,
                direction = TransferDirection.RECEIVED,
                peerName = offer.senderName,
                summaryName = summaryName,
                totalBytes = totalBytes,
                error = error
            )
        )
    }
}
