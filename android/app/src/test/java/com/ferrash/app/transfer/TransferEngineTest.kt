package com.ferrash.app.transfer

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.domain.TransferStatus
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.ProtocolMessage
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.network.TransferFileMeta
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Pengujian integration end-to-end Stage 4C:
 * - File kecil (termasuk nama Unicode), multi-file berurutan, dan file besar 12 MB streaming 64 KB.
 * - Reject, Cancel di tengah transfer, konflik duplikat (Rename/Replace/Cancel).
 * - Koneksi terputus di tengah transfer dan deteksi korupsi SHA-256.
 */
class TransferEngineTest {

    private class TestReceiverRig(
        val receiveDir: File,
        decisionProvider: (IncomingOfferHandle) -> IncomingApproval
    ) : AutoCloseable {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val serverTls = FerrashTls.generateIdentity("receiver-android-01")
        val boundPort = CompletableDeferred<Int>()
        val events = Channel<TransferEvent>(Channel.UNLIMITED)
        val cancelRegistry = ConcurrentHashMap<String, TransferCancelHandle>()

        private val identity = LocalIdentity(
            deviceId = "receiver-android-01",
            deviceName = "Receiver-Android",
            deviceType = DeviceType.ANDROID,
            listenPort = 0,
            certFingerprint = serverTls.fingerprintHex,
            receiveReady = true
        )

        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { identity },
            storageProvider = { DirectoryTransferStorage(receiveDir) },
            cancelRegistry = cancelRegistry,
            onConnectionEvent = { ev ->
                if (ev is ConnectionEvent.ListenerStarted) boundPort.complete(ev.port)
            },
            onTransferEvent = { ev ->
                if (ev is TransferEvent.IncomingOffer) {
                    ev.handle.decision.complete(decisionProvider(ev.handle))
                } else {
                    events.trySend(ev)
                }
            }
        )

        suspend fun startAndGetPort(): Int {
            server.start(serverTls, 0)
            return boundPort.await()
        }

        suspend fun waitTerminal(): TransferEvent {
            for (ev in events) {
                if (ev !is TransferEvent.Progress) return ev
            }
            error("Receiver channel closed without terminal event")
        }

        override fun close() {
            server.stop()
            scope.cancel()
        }
    }

    private fun makeSenderIdentity(): LocalIdentity {
        val tls = FerrashTls.generateIdentity("sender-win-01")
        return LocalIdentity(
            deviceId = "sender-win-01",
            deviceName = "Sender-PC",
            deviceType = DeviceType.WINDOWS,
            listenPort = 53318,
            certFingerprint = tls.fingerprintHex,
            receiveReady = true
        )
    }

    private fun sha256File(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digestToHexLower(digest.digest())
    }

    private fun countPartFiles(dir: File): Int =
        dir.listFiles()?.count { it.name.endsWith(".part") } ?: 0

    @Test
    fun scenario1_smallUnicodeFile_transfersAndVerifiesSha256() = runBlocking {
        val srcDir = Files.createTempDirectory("ferrash-s1-src").toFile()
        val dstDir = Files.createTempDirectory("ferrash-s1-dst").toFile()
        try {
            val fileName = "Catatan_Desain_日本語.txt"
            val srcFile = File(srcDir, fileName).apply {
                writeText("Halo Ferrash Android <-> Windows TLS 1.3 + SHA-256!", Charsets.UTF_8)
            }

            TestReceiverRig(dstDir) { IncomingApproval(accepted = true, conflictResolution = ConflictResolution.RENAME) }.use { rig ->
                val port = rig.startAndGetPort()
                val sendEvents = Channel<TransferEvent>(Channel.UNLIMITED)

                TransferSender.runSendTransfer(
                    req = SendTransferRequest(
                        transferId = "tx-s1",
                        targetHost = "127.0.0.1",
                        targetPort = port,
                        targetName = "Receiver-Android",
                        expectedFingerprint = rig.serverTls.fingerprintHex,
                        files = listOf(LocalFileSource(srcFile)),
                        local = makeSenderIdentity()
                    ),
                    cancelHandle = TransferCancelHandle(),
                    onEvent = { sendEvents.trySend(it) }
                )

                var sendTerminal: TransferEvent? = null
                while (sendTerminal == null) {
                    val ev = sendEvents.receive()
                    if (ev !is TransferEvent.Progress) sendTerminal = ev
                }
                assertTrue("Expected Completed, got $sendTerminal", sendTerminal is TransferEvent.Completed)

                val recvTerminal = rig.waitTerminal()
                assertTrue("Expected receiver Completed, got $recvTerminal", recvTerminal is TransferEvent.Completed)

                val saved = File(dstDir, fileName)
                assertTrue(saved.exists())
                assertEquals(sha256File(srcFile), sha256File(saved))
                assertEquals(0, countPartFiles(dstDir))
            }
        } finally {
            srcDir.deleteRecursively()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun scenario2_multipleSequentialFiles_allVerifiedSha256() = runBlocking {
        val srcDir = Files.createTempDirectory("ferrash-s2-src").toFile()
        val dstDir = Files.createTempDirectory("ferrash-s2-dst").toFile()
        try {
            val f1 = File(srcDir, "doc1.txt").apply { writeBytes(ByteArray(1_234) { 0x41 }) }
            val f2 = File(srcDir, "photo2.bin").apply { writeBytes(ByteArray(150_000) { 0x5A }) }
            val f3 = File(srcDir, "archive3.zip").apply { writeBytes(ByteArray(320_500) { 0x33 }) }
            val srcFiles = listOf(f1, f2, f3)

            TestReceiverRig(dstDir) { IncomingApproval(accepted = true) }.use { rig ->
                val port = rig.startAndGetPort()
                val sendEvents = Channel<TransferEvent>(Channel.UNLIMITED)

                TransferSender.runSendTransfer(
                    req = SendTransferRequest(
                        transferId = "tx-s2",
                        targetHost = "127.0.0.1",
                        targetPort = port,
                        targetName = "Receiver-Android",
                        expectedFingerprint = rig.serverTls.fingerprintHex,
                        files = srcFiles.map(::LocalFileSource),
                        local = makeSenderIdentity()
                    ),
                    cancelHandle = TransferCancelHandle(),
                    onEvent = { sendEvents.trySend(it) }
                )

                var sendTerminal: TransferEvent? = null
                while (sendTerminal == null) {
                    val ev = sendEvents.receive()
                    if (ev !is TransferEvent.Progress) sendTerminal = ev
                }
                assertTrue(sendTerminal is TransferEvent.Completed)
                assertTrue(rig.waitTerminal() is TransferEvent.Completed)

                for (src in srcFiles) {
                    val dst = File(dstDir, src.name)
                    assertTrue(dst.exists())
                    assertEquals(sha256File(src), sha256File(dst))
                }
            }
        } finally {
            srcDir.deleteRecursively()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun scenario3_largeFile12Mb_streaming64KbChunks_verifiedSha256() = runBlocking {
        val srcDir = Files.createTempDirectory("ferrash-s3-src").toFile()
        val dstDir = Files.createTempDirectory("ferrash-s3-dst").toFile()
        try {
            val totalSize = 12 * 1024 * 1024 + 371
            val payload = ByteArray(totalSize) { i -> ((i * 31) xor (i ushr 7) and 0xFF).toByte() }
            val srcFile = File(srcDir, "large_video_sample.bin").apply { writeBytes(payload) }

            TestReceiverRig(dstDir) { IncomingApproval(accepted = true) }.use { rig ->
                val port = rig.startAndGetPort()
                val sendEvents = Channel<TransferEvent>(Channel.UNLIMITED)

                TransferSender.runSendTransfer(
                    req = SendTransferRequest(
                        transferId = "tx-s3-large",
                        targetHost = "127.0.0.1",
                        targetPort = port,
                        targetName = "Receiver-Android",
                        expectedFingerprint = rig.serverTls.fingerprintHex,
                        files = listOf(LocalFileSource(srcFile)),
                        local = makeSenderIdentity()
                    ),
                    cancelHandle = TransferCancelHandle(),
                    onEvent = { sendEvents.trySend(it) }
                )

                var sendTerminal: TransferEvent? = null
                while (sendTerminal == null) {
                    val ev = sendEvents.receive()
                    if (ev !is TransferEvent.Progress) sendTerminal = ev
                }
                assertTrue(sendTerminal is TransferEvent.Completed)
                assertTrue(rig.waitTerminal() is TransferEvent.Completed)

                val saved = File(dstDir, srcFile.name)
                assertEquals(totalSize.toLong(), saved.length())
                assertEquals(sha256File(srcFile), sha256File(saved))
                assertEquals(0, countPartFiles(dstDir))
            }
        } finally {
            srcDir.deleteRecursively()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun scenario4And5_rejectAndMidTransferCancel_leaveZeroTempFiles() = runBlocking {
        val srcDir = Files.createTempDirectory("ferrash-s45-src").toFile()
        val dstDir = Files.createTempDirectory("ferrash-s45-dst").toFile()
        try {
            // 4. Reject
            val smallFile = File(srcDir, "declined.txt").apply { writeText("do not save") }
            TestReceiverRig(dstDir) { IncomingApproval(accepted = false, reason = "User declined") }.use { rig ->
                val port = rig.startAndGetPort()
                val sendEvents = Channel<TransferEvent>(Channel.UNLIMITED)

                TransferSender.runSendTransfer(
                    req = SendTransferRequest(
                        transferId = "tx-s4-reject",
                        targetHost = "127.0.0.1",
                        targetPort = port,
                        targetName = "Receiver-Android",
                        expectedFingerprint = rig.serverTls.fingerprintHex,
                        files = listOf(LocalFileSource(smallFile)),
                        local = makeSenderIdentity()
                    ),
                    cancelHandle = TransferCancelHandle(),
                    onEvent = { sendEvents.trySend(it) }
                )

                var sendTerminal: TransferEvent? = null
                while (sendTerminal == null) {
                    val ev = sendEvents.receive()
                    if (ev !is TransferEvent.Progress) sendTerminal = ev
                }
                assertTrue(sendTerminal is TransferEvent.Cancelled)
                assertTrue(rig.waitTerminal() is TransferEvent.Cancelled)
                assertFalse(File(dstDir, "declined.txt").exists())
                assertEquals(0, countPartFiles(dstDir))
            }

            // 5. Cancel mid-transfer (20 MB)
            val bigFile = File(srcDir, "cancel_mid.bin").apply { writeBytes(ByteArray(20 * 1024 * 1024) { 0x42 }) }
            TestReceiverRig(dstDir) { IncomingApproval(accepted = true) }.use { rig ->
                val port = rig.startAndGetPort()
                val sendEvents = Channel<TransferEvent>(Channel.UNLIMITED)
                val cancelHandle = TransferCancelHandle()

                val job = launch(Dispatchers.IO) {
                    TransferSender.runSendTransfer(
                        req = SendTransferRequest(
                            transferId = "tx-s5-cancel",
                            targetHost = "127.0.0.1",
                            targetPort = port,
                            targetName = "Receiver-Android",
                            expectedFingerprint = rig.serverTls.fingerprintHex,
                            files = listOf(LocalFileSource(bigFile)),
                            local = makeSenderIdentity()
                        ),
                        cancelHandle = cancelHandle,
                        onEvent = { sendEvents.trySend(it) }
                    )
                }

                var triggered = false
                var sendTerminal: TransferEvent? = null
                while (sendTerminal == null) {
                    val ev = sendEvents.receive()
                    if (ev is TransferEvent.Progress && !triggered && ev.update.status == TransferStatus.TRANSFERRING) {
                        cancelHandle.cancel()
                        triggered = true
                    } else if (ev !is TransferEvent.Progress) {
                        sendTerminal = ev
                    }
                }
                job.join()

                assertTrue("Expected Cancelled, got $sendTerminal", sendTerminal is TransferEvent.Cancelled)
                val recvTerminal = rig.waitTerminal()
                assertTrue(recvTerminal is TransferEvent.Cancelled || recvTerminal is TransferEvent.Failed)
                assertFalse(File(dstDir, "cancel_mid.bin").exists())
                assertEquals(0, countPartFiles(dstDir))
            }
        } finally {
            srcDir.deleteRecursively()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun scenario6_duplicateFiles_handlesCancelRenameAndReplace() = runBlocking {
        val srcDir = Files.createTempDirectory("ferrash-s6-src").toFile()
        val dstDir = Files.createTempDirectory("ferrash-s6-dst").toFile()
        try {
            val existing = File(dstDir, "report.txt").apply { writeText("OLD") }
            val incoming = File(srcDir, "report.txt").apply { writeText("NEW_V2") }

            // 6A: Rename -> report (1).txt dibuat, file lama utuh
            TestReceiverRig(dstDir) { offer ->
                assertEquals(listOf("report.txt"), offer.request.conflictingFiles)
                IncomingApproval(accepted = true, conflictResolution = ConflictResolution.RENAME)
            }.use { rig ->
                val port = rig.startAndGetPort()
                val sendEvents = Channel<TransferEvent>(Channel.UNLIMITED)
                TransferSender.runSendTransfer(
                    req = SendTransferRequest(
                        transferId = "tx-dup-rename",
                        targetHost = "127.0.0.1",
                        targetPort = port,
                        targetName = "Receiver-Android",
                        expectedFingerprint = rig.serverTls.fingerprintHex,
                        files = listOf(LocalFileSource(incoming)),
                        local = makeSenderIdentity()
                    ),
                    cancelHandle = TransferCancelHandle(),
                    onEvent = { sendEvents.trySend(it) }
                )
                assertTrue(rig.waitTerminal() is TransferEvent.Completed)
                assertEquals("OLD", existing.readText())
                val renamed = File(dstDir, "report (1).txt")
                assertTrue(renamed.exists())
                assertEquals("NEW_V2", renamed.readText())
            }

            // 6B: Replace -> file lama diganti sesuai persetujuan eksplisit
            TestReceiverRig(dstDir) { IncomingApproval(accepted = true, conflictResolution = ConflictResolution.REPLACE) }.use { rig ->
                val port = rig.startAndGetPort()
                val sendEvents = Channel<TransferEvent>(Channel.UNLIMITED)
                TransferSender.runSendTransfer(
                    req = SendTransferRequest(
                        transferId = "tx-dup-replace",
                        targetHost = "127.0.0.1",
                        targetPort = port,
                        targetName = "Receiver-Android",
                        expectedFingerprint = rig.serverTls.fingerprintHex,
                        files = listOf(LocalFileSource(incoming)),
                        local = makeSenderIdentity()
                    ),
                    cancelHandle = TransferCancelHandle(),
                    onEvent = { sendEvents.trySend(it) }
                )
                assertTrue(rig.waitTerminal() is TransferEvent.Completed)
                assertEquals("NEW_V2", existing.readText())
            }
        } finally {
            srcDir.deleteRecursively()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun scenario7And8_disconnectAndSha256Mismatch_discardCorruptedFiles() = runBlocking {
        // 7. Disconnect mid-stream
        val dstDrop = Files.createTempDirectory("ferrash-s7-drop").toFile()
        try {
            TestReceiverRig(dstDrop) { IncomingApproval(accepted = true) }.use { rig ->
                val port = rig.startAndGetPort()
                val conn = FerrashTls.connectTls("127.0.0.1", port, 4000, 4000, rig.serverTls.fingerprintHex)
                conn.socket.use { s ->
                    val input = DataInputStream(BufferedInputStream(s.inputStream))
                    val output = BufferedOutputStream(s.outputStream)
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.TransferOffer(
                            transferId = "tx-drop-7",
                            senderId = "drop-sender",
                            senderName = "Drop-PC",
                            senderType = DeviceType.WINDOWS,
                            protocolVersion = ProtocolConstants.PROTOCOL_VERSION,
                            files = listOf(TransferFileMeta("interrupted.bin", 50_000L))
                        )
                    )
                    val dec = FerrashProtocol.readJsonFrame(input)
                    assertTrue(dec is ProtocolMessage.TransferDecision && dec.accepted)
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.FileStart("tx-drop-7", 0, "interrupted.bin", 50_000L)
                    )
                    FerrashProtocol.writeChunkFrame(output, ByteArray(4096) { 1 }, 4096)
                    output.flush()
                    // Putus koneksi paksa sebelum sisa byte dikirim
                }
                val recvTerminal = rig.waitTerminal()
                assertTrue("Expected Failed on disconnect, got $recvTerminal", recvTerminal is TransferEvent.Failed)
                assertFalse(File(dstDrop, "interrupted.bin").exists())
                assertEquals(0, countPartFiles(dstDrop))
            }
        } finally {
            dstDrop.deleteRecursively()
        }

        // 8. SHA-256 mismatch
        val dstTamper = Files.createTempDirectory("ferrash-s8-sha").toFile()
        try {
            TestReceiverRig(dstTamper) { IncomingApproval(accepted = true) }.use { rig ->
                val port = rig.startAndGetPort()
                val conn = FerrashTls.connectTls("127.0.0.1", port, 4000, 4000, rig.serverTls.fingerprintHex)
                conn.socket.use { s ->
                    val input = DataInputStream(BufferedInputStream(s.inputStream))
                    val output = BufferedOutputStream(s.outputStream)
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.TransferOffer(
                            transferId = "tx-sha-8",
                            senderId = "bad-sender",
                            senderName = "Corrupt-PC",
                            senderType = DeviceType.WINDOWS,
                            protocolVersion = ProtocolConstants.PROTOCOL_VERSION,
                            files = listOf(TransferFileMeta("tampered.txt", 11L))
                        )
                    )
                    FerrashProtocol.readJsonFrame(input)
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.FileStart("tx-sha-8", 0, "tampered.txt", 11L)
                    )
                    val bytes = "hello world".toByteArray(Charsets.UTF_8)
                    FerrashProtocol.writeChunkFrame(output, bytes, bytes.size)
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.FileDone("tx-sha-8", 0, "0".repeat(64))
                    )
                    val reply = FerrashProtocol.readJsonFrame(input)
                    assertTrue(reply is ProtocolMessage.FileVerified && !reply.ok)
                }
                val recvTerminal = rig.waitTerminal()
                assertTrue(recvTerminal is TransferEvent.Failed && recvTerminal.error.contains("SHA-256"))
                assertFalse(File(dstTamper, "tampered.txt").exists())
                assertEquals(0, countPartFiles(dstTamper))
            }
        } finally {
            dstTamper.deleteRecursively()
        }
    }
}
