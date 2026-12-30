package com.ferrash.app

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.TransferStatus
import com.ferrash.app.network.ConnectionDiagnostics
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.DiagnosticErrorCode
import com.ferrash.app.network.TechnicalDiagnosticDetails
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocolV2
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.FileEntryV2
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.settings.AppLanguage
import com.ferrash.app.settings.TrustedDevice
import com.ferrash.app.transfer.ClientResumeHandleV2
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.LocalFileSource
import com.ferrash.app.transfer.OutboundResumeStatus
import com.ferrash.app.transfer.OutboundResumeStore
import com.ferrash.app.transfer.PersistedOutboundFile
import com.ferrash.app.transfer.PersistedOutboundResume
import com.ferrash.app.transfer.ReceivePolicy
import com.ferrash.app.transfer.ResumeStore
import com.ferrash.app.transfer.SendTransferRequest
import com.ferrash.app.transfer.TempPartHandle
import com.ferrash.app.transfer.TransferDestinationStorage
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.TransferSender
import com.ferrash.app.transfer.V2TransferEngine
import com.ferrash.app.transfer.V2TransferState
import com.ferrash.app.transfer.digestToHexLower
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Comprehensive Android Resume Transfer test suite covering:
 * - Scenario 1: Normal transfer to completion + outbound store cleanup + SHA-256 verification.
 * - Scenarios 2, 3, 4 & 16: Disconnect at 10%, 50%, 90% -> resume -> full SHA-256 verification.
 * - Scenarios 5, 6 & 7: App closed / crashed (`TRANSFERRING`/`RESUMING` recovery) + peer reconnect on new port.
 * - Scenarios 8, 9 & 10: Source file changed (size & content), partial file corrupted, partial file missing.
 * - Scenario 11: Storage full (`INSUFFICIENT_STORAGE`) pre-check rejection.
 * - Scenario 12: Multiple consecutive resumes (10% -> 50% -> 90% -> 100%).
 * - Scenario 13: Cancel during resume without committing partial file.
 * - Scenario 17: Legacy v1 peer compatibility & Smart Connection Diagnostics differentiation.
 */
class ResumeTransferTest {

    private fun makeTempDir(label: String): File {
        val dir = File(System.getProperty("java.io.tmpdir"), "ferrash-and-res-$label-${UUID.randomUUID()}")
        dir.mkdirs()
        return dir
    }

    private fun sha256Hex(bytes: ByteArray): String =
        digestToHexLower(MessageDigest.getInstance("SHA-256").digest(bytes))

    @Test
    fun scenario01NormalTransferCompletesAndCleansOutboundStore(): Unit = runBlocking {
        val srcDir = makeTempDir("s01-src")
        val dstDir = makeTempDir("s01-dst")
        val outDir = makeTempDir("s01-out")

        val srvId = FerrashTls.generateIdentity("and-srv-s01")
        val cliId = FerrashTls.generateIdentity("and-cli-s01")
        val trusted = listOf(TrustedDevice("and-cli-s01", "CliS01", DeviceType.ANDROID, cliId.fingerprintHex))

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("and-srv-s01", "SrvS01", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true, trustedDevices = trusted) },
            resumeStore = ResumeStore(File(dstDir, ".resume"))
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        val payload = ByteArray(600_000) { i -> ((i * 29 + 7) % 251).toByte() }
        val srcFile = File(srcDir, "normal.bin").apply { writeBytes(payload) }
        val outboundStore = OutboundResumeStore(outDir)

        val outcome = V2TransferEngine.runV2SendTransfer(
            req = SendTransferRequest(
                transferId = "tx-and-s01",
                targetHost = "127.0.0.1",
                targetPort = port,
                targetName = "SrvS01",
                expectedFingerprint = srvId.fingerprintHex,
                files = listOf(LocalFileSource(srcFile)),
                local = LocalIdentity("and-cli-s01", "CliS01", DeviceType.ANDROID, 54301, cliId.fingerprintHex, true),
                clientIdentity = cliId
            ),
            cancelHandle = TransferCancelHandle(),
            outboundStore = outboundStore,
            targetDeviceId = "and-srv-s01",
            candidateIps = listOf("127.0.0.1"),
            sourceDescriptors = listOf(
                PersistedOutboundFile(0, srcFile.absolutePath, false, "normal.bin", null, payload.size.toLong(), false)
            ),
            onEvent = {}
        )

        assertEquals("err=${outcome.errorMessage}", V2TransferState.COMPLETED, outcome.finalState)
        assertNull("Completed transfer must be removed from OutboundResumeStore", outboundStore.get("tx-and-s01"))
        val saved = File(dstDir, "normal.bin").readBytes()
        assertEquals(sha256Hex(payload), sha256Hex(saved))

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
        outDir.deleteRecursively()
    }

    @Test
    fun scenarios02_03_04_16ResumeFrom10_50_90PercentAndVerifySha256(): Unit = runBlocking {
        for (pct in listOf(10, 50, 90)) {
            val srcDir = makeTempDir("pct-$pct-src")
            val dstDir = makeTempDir("pct-$pct-dst")
            val srvId = FerrashTls.generateIdentity("and-srv-p$pct")
            val cliId = FerrashTls.generateIdentity("and-cli-p$pct")

            val payload = ByteArray(1_000_000) { i -> ((i * 41 + pct) % 253).toByte() }
            val splitAt = payload.size * pct / 100
            val srcFile = File(srcDir, "clip_$pct.bin").apply { writeBytes(payload) }
            val entry = FileEntryV2(0, "clip_$pct.bin", payload.size.toLong(), null)
            val manifestSha = FerrashProtocolV2.computeManifestSha256(listOf(entry))

            val store = ResumeStore(File(dstDir, ".resume"))
            val rec = store.createSession(
                peerFingerprint = cliId.fingerprintHex,
                transferId = "tx-and-pct-$pct",
                manifestSha256 = manifestSha,
                conflictResolution = ConflictResolution.RENAME,
                fileSpecs = listOf(Triple(0, entry.name, null to entry.sizeBytes))
            )
            val partFile = File(rec.files.first().tempPartPath)
            partFile.writeBytes(payload.copyOfRange(0, splitAt))
            assertFalse("Partial file must not appear as completed file", File(dstDir, entry.name).exists())

            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            val started = CompletableDeferred<Int>()
            val server = FerrashTlsServer(
                scope = scope,
                identityProvider = { LocalIdentity("and-srv-p$pct", "SrvPct", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
                storageProvider = { DirectoryTransferStorage(dstDir) },
                cancelRegistry = ConcurrentHashMap(),
                onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
                onTransferEvent = {},
                policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true) },
                resumeStore = store
            )
            server.start(srvId, 0)
            val port = withTimeout(5_000) { started.await() }

            val events = CopyOnWriteArrayList<TransferEvent>()
            val handle = ClientResumeHandleV2(
                transferId = "tx-and-pct-$pct",
                resumeToken = rec.resumeToken,
                manifestSha256 = manifestSha,
                targetHost = "127.0.0.1",
                targetPort = port,
                targetName = "SrvPct",
                expectedFingerprint = srvId.fingerprintHex,
                files = listOf(LocalFileSource(srcFile) to entry)
            )

            val out = V2TransferEngine.runV2ResumeFile(
                handle = handle,
                fileIndex = 0,
                local = LocalIdentity("and-cli-p$pct", "CliPct", DeviceType.ANDROID, 54310, cliId.fingerprintHex, true),
                clientIdentity = cliId,
                cancelHandle = TransferCancelHandle(),
                onEvent = { events.add(it) }
            )

            assertEquals("pct=$pct err=${out.errorMessage}", V2TransferState.COMPLETED, out.finalState)
            assertTrue(events.any { it is TransferEvent.Progress && it.update.status == TransferStatus.RESUMING })
            for (ev in events) {
                if (ev is TransferEvent.Progress && ev.update.status == TransferStatus.TRANSFERRING) {
                    assertTrue(
                        "pct=$pct: transferredBytes=${ev.update.transferredBytes} must not regress below $splitAt",
                        ev.update.transferredBytes >= splitAt.toLong()
                    )
                }
            }

            val saved = File(dstDir, entry.name).readBytes()
            assertEquals(sha256Hex(payload), sha256Hex(saved))
            assertFalse("Part file must be gone after commit", partFile.exists())

            server.stop()
            scope.cancel()
            srcDir.deleteRecursively()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun scenarios05_06_07AppCloseCrashRecoveryAndPeerReconnectNewPort(): Unit = runBlocking {
        val srcDir = makeTempDir("s0567-src")
        val dstDir = makeTempDir("s0567-dst")
        val outDir = makeTempDir("s0567-out")
        val srvId = FerrashTls.generateIdentity("and-srv-0567")
        val cliId = FerrashTls.generateIdentity("and-cli-0567")

        val payload = ByteArray(700_000) { i -> ((i * 17 + 3) % 251).toByte() }
        val srcFile = File(srcDir, "backup.zip").apply { writeBytes(payload) }
        val entry = FileEntryV2(0, "backup.zip", payload.size.toLong(), null)
        val manifestSha = FerrashProtocolV2.computeManifestSha256(listOf(entry))

        // 1. Seed receiver store + 40% `.part`
        val resumeDir = File(dstDir, ".resume")
        val rec = ResumeStore(resumeDir).createSession(
            peerFingerprint = cliId.fingerprintHex,
            transferId = "tx-and-crash",
            manifestSha256 = manifestSha,
            conflictResolution = ConflictResolution.RENAME,
            fileSpecs = listOf(Triple(0, entry.name, null to entry.sizeBytes))
        )
        File(rec.files.first().tempPartPath).writeBytes(payload.copyOfRange(0, 280_000))

        // 2. Seed outbound store in TRANSFERRING state pointing to an OLD port (59998) — simulating crash!
        val now = ResumeStore.currentUnixSeconds()
        OutboundResumeStore(outDir).upsert(
            PersistedOutboundResume(
                transferId = "tx-and-crash",
                resumeToken = rec.resumeToken,
                manifestSha256 = manifestSha,
                targetDeviceId = "and-srv-0567",
                targetHost = "127.0.0.1",
                candidateIps = listOf("127.0.0.1"),
                targetPort = 59998,
                targetName = "SrvReconnect",
                expectedFingerprint = srvId.fingerprintHex,
                files = listOf(
                    PersistedOutboundFile(0, srcFile.absolutePath, false, "backup.zip", null, payload.size.toLong(), false)
                ),
                transferredBytes = 280_000L,
                totalBytes = payload.size.toLong(),
                status = OutboundResumeStatus.TRANSFERRING,
                createdAtUnix = now,
                updatedAtUnix = now,
                expiresAtUnix = now + ResumeStore.DEFAULT_RESUME_TTL_SECONDS
            )
        )

        // 3. Re-instantiate stores after simulated crash/restart!
        val recoveredStore = OutboundResumeStore(outDir)
        val recovered = recoveredStore.loadRecoveredSessions()
        assertEquals(1, recovered.size)
        assertEquals(OutboundResumeStatus.INTERRUPTED, recovered.first().status)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("and-srv-0567", "SrvReconnect", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true) },
            resumeStore = ResumeStore(resumeDir)
        )
        server.start(srvId, 0)
        val newPort = withTimeout(5_000) { started.await() }
        assertNotEquals(59998, newPort)

        val r = recovered.first()
        val out = V2TransferEngine.runV2ResumeFile(
            handle = ClientResumeHandleV2(
                transferId = r.transferId,
                resumeToken = r.resumeToken,
                manifestSha256 = r.manifestSha256,
                targetHost = "127.0.0.1",
                targetPort = newPort,
                targetName = r.targetName,
                expectedFingerprint = r.expectedFingerprint,
                files = listOf(LocalFileSource(File(r.files.first().sourceUriOrPath)) to entry)
            ),
            fileIndex = 0,
            local = LocalIdentity("and-cli-0567", "CliReconnect", DeviceType.ANDROID, 54320, cliId.fingerprintHex, true),
            clientIdentity = cliId,
            cancelHandle = TransferCancelHandle(),
            outboundStore = recoveredStore,
            onEvent = {}
        )

        assertEquals("err=${out.errorMessage}", V2TransferState.COMPLETED, out.finalState)
        assertNull(recoveredStore.get("tx-and-crash"))
        assertArrayEquals(payload, File(dstDir, "backup.zip").readBytes())

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
        outDir.deleteRecursively()
    }

    @Test
    fun scenarios08_09_10SourceChangedPartialCorruptedAndPartialMissing(): Unit = runBlocking {
        val srcDir = makeTempDir("s08910-src")
        val dstDir = makeTempDir("s08910-dst")
        val srvId = FerrashTls.generateIdentity("and-srv-int")
        val cliId = FerrashTls.generateIdentity("and-cli-int")

        val payload = ByteArray(400_000) { i -> ((i * 37 + 5) % 251).toByte() }
        val srcFile = File(srcDir, "doc.bin").apply { writeBytes(payload) }
        val entry = FileEntryV2(0, "doc.bin", payload.size.toLong(), null)
        val manifestSha = FerrashProtocolV2.computeManifestSha256(listOf(entry))
        val store = ResumeStore(File(dstDir, ".resume"))

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("and-srv-int", "SrvInt", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true) },
            resumeStore = store
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }
        val cliLocal = LocalIdentity("and-cli-int", "CliInt", DeviceType.ANDROID, 54330, cliId.fingerprintHex, true)

        // 8A: Source file size changed -> fails before TCP dial with RESUME_MANIFEST_MISMATCH -> RESUME_SOURCE_CHANGED
        val resizedFile = File(srcDir, "doc_resized.bin").apply { writeBytes(payload.copyOfRange(0, payload.size - 100)) }
        val r8a = store.createSession(cliId.fingerprintHex, "tx-and-8a", manifestSha, ConflictResolution.RENAME, listOf(Triple(0, "doc.bin", null to entry.sizeBytes)))
        File(r8a.files.first().tempPartPath).writeBytes(payload.copyOfRange(0, 100_000))
        val out8a = V2TransferEngine.runV2ResumeFile(
            ClientResumeHandleV2("tx-and-8a", r8a.resumeToken, manifestSha, "127.0.0.1", port, "SrvInt", srvId.fingerprintHex, listOf(LocalFileSource(resizedFile) to entry)),
            0, cliLocal, cliId, TransferCancelHandle(), onEvent = {}
        )
        assertEquals(FerrashErrorCode.RESUME_MANIFEST_MISMATCH, out8a.errorCode)
        assertEquals(
            DiagnosticErrorCode.RESUME_SOURCE_CHANGED,
            ConnectionDiagnostics.fromFerrashErrorCode(out8a.errorCode!!, out8a.errorMessage)
        )

        // 8B: Source file same size but modified prefix byte -> RESUME_PREFIX_MISMATCH
        val edited = payload.copyOf().also { it[512] = (it[512].toInt() xor 0xAA).toByte() }
        val editedFile = File(srcDir, "doc_edited.bin").apply { writeBytes(edited) }
        val r8b = store.createSession(cliId.fingerprintHex, "tx-and-8b", manifestSha, ConflictResolution.RENAME, listOf(Triple(0, "doc.bin", null to entry.sizeBytes)))
        File(r8b.files.first().tempPartPath).writeBytes(payload.copyOfRange(0, 150_000))
        val out8b = V2TransferEngine.runV2ResumeFile(
            ClientResumeHandleV2("tx-and-8b", r8b.resumeToken, manifestSha, "127.0.0.1", port, "SrvInt", srvId.fingerprintHex, listOf(LocalFileSource(editedFile) to entry)),
            0, cliLocal, cliId, TransferCancelHandle(), onEvent = {}
        )
        assertEquals(FerrashErrorCode.RESUME_PREFIX_MISMATCH, out8b.errorCode)

        // 9: Corrupted partial `.part` on receiver disk -> rejected & deleted
        val r9 = store.createSession(cliId.fingerprintHex, "tx-and-9", manifestSha, ConflictResolution.RENAME, listOf(Triple(0, "doc.bin", null to entry.sizeBytes)))
        val badPart = File(r9.files.first().tempPartPath)
        badPart.writeBytes(payload.copyOfRange(0, 160_000).also { it[2048] = (it[2048].toInt() xor 0xFF).toByte() })
        val out9 = V2TransferEngine.runV2ResumeFile(
            ClientResumeHandleV2("tx-and-9", r9.resumeToken, manifestSha, "127.0.0.1", port, "SrvInt", srvId.fingerprintHex, listOf(LocalFileSource(srcFile) to entry)),
            0, cliLocal, cliId, TransferCancelHandle(), onEvent = {}
        )
        assertEquals(FerrashErrorCode.RESUME_PREFIX_MISMATCH, out9.errorCode)
        assertFalse(badPart.exists())

        // 10: Partial `.part` deleted/missing on receiver disk -> rejected & mapped to RESUME_PARTIAL_MISSING
        val r10 = store.createSession(cliId.fingerprintHex, "tx-and-10", manifestSha, ConflictResolution.RENAME, listOf(Triple(0, "doc.bin", null to entry.sizeBytes)))
        val missingPart = File(r10.files.first().tempPartPath)
        assertFalse(missingPart.exists())
        val out10 = V2TransferEngine.runV2ResumeFile(
            ClientResumeHandleV2("tx-and-10", r10.resumeToken, manifestSha, "127.0.0.1", port, "SrvInt", srvId.fingerprintHex, listOf(LocalFileSource(srcFile) to entry)),
            0, cliLocal, cliId, TransferCancelHandle(), onEvent = {}
        )
        assertEquals(FerrashErrorCode.RESUME_PREFIX_MISMATCH, out10.errorCode)
        assertEquals(
            DiagnosticErrorCode.RESUME_PARTIAL_MISSING,
            ConnectionDiagnostics.fromFerrashErrorCode(out10.errorCode!!, out10.errorMessage)
        )

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }

    @Test
    fun scenario11StorageFullRejectsTransferBeforeWriting(): Unit = runBlocking {
        val srcDir = makeTempDir("s11-src")
        val dstDir = makeTempDir("s11-dst")
        val srvId = FerrashTls.generateIdentity("and-srv-s11")
        val cliId = FerrashTls.generateIdentity("and-cli-s11")

        // Custom storage reporting only 4 KiB free space
        val fullStorage = object : TransferDestinationStorage {
            private val delegate = DirectoryTransferStorage(dstDir)
            override fun availableFreeBytes(): Long = 4_096L
            override fun findExistingConflicts(fileNames: List<String>) = delegate.findExistingConflicts(fileNames)
            override fun createTempPart(): TempPartHandle = delegate.createTempPart()
            override fun commitTempFile(tempPart: TempPartHandle, fileName: String, resolution: ConflictResolution, relativePath: String?) =
                delegate.commitTempFile(tempPart, fileName, resolution, relativePath)
        }

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("and-srv-s11", "FullPhone", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { fullStorage },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true) },
            resumeStore = ResumeStore(File(dstDir, ".resume"))
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        val srcFile = File(srcDir, "huge.bin").apply { writeBytes(ByteArray(256 * 1024) { 7 }) }
        val out = V2TransferEngine.runV2SendTransfer(
            req = SendTransferRequest(
                transferId = "tx-and-s11",
                targetHost = "127.0.0.1",
                targetPort = port,
                targetName = "FullPhone",
                expectedFingerprint = srvId.fingerprintHex,
                files = listOf(LocalFileSource(srcFile)),
                local = LocalIdentity("and-cli-s11", "CliS11", DeviceType.ANDROID, 54340, cliId.fingerprintHex, true),
                clientIdentity = cliId
            ),
            cancelHandle = TransferCancelHandle(),
            onEvent = {}
        )

        assertEquals(FerrashErrorCode.INSUFFICIENT_STORAGE, out.errorCode)
        assertEquals(
            DiagnosticErrorCode.TX_INSUFFICIENT_STORAGE,
            ConnectionDiagnostics.fromFerrashErrorCode(out.errorCode!!, out.errorMessage)
        )
        assertFalse(File(dstDir, "huge.bin").exists())

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }

    @Test
    fun scenario12MultipleConsecutiveResumes10_50_90_100(): Unit = runBlocking {
        val srcDir = makeTempDir("s12-src")
        val dstDir = makeTempDir("s12-dst")
        val srvId = FerrashTls.generateIdentity("and-srv-s12")
        val cliId = FerrashTls.generateIdentity("and-cli-s12")

        val payload = ByteArray(1_200_000) { i -> ((i * 59 + 13) % 251).toByte() }
        val srcFile = File(srcDir, "multihop.bin").apply { writeBytes(payload) }
        val entry = FileEntryV2(0, "multihop.bin", payload.size.toLong(), null)
        val manifestSha = FerrashProtocolV2.computeManifestSha256(listOf(entry))
        val store = ResumeStore(File(dstDir, ".resume"))
        val rec = store.createSession(cliId.fingerprintHex, "tx-and-s12", manifestSha, ConflictResolution.RENAME, listOf(Triple(0, entry.name, null to entry.sizeBytes)))
        val partFile = File(rec.files.first().tempPartPath)
        val key = rec.compositeKey()

        // 10% -> 50% -> 90% validated prefix checkpoints
        for (offset in listOf(120_000, 600_000, 1_080_000)) {
            partFile.writeBytes(payload.copyOfRange(0, offset))
            val verified = store.validateAndHashPartial(key, rec.resumeToken, manifestSha, 0, entry.sizeBytes, peerRevoked = false)
            assertEquals(offset.toLong(), verified.resumeOffset)
            assertEquals(sha256Hex(payload.copyOfRange(0, offset)), verified.prefixSha256)
        }

        // Final hop 90% -> 100% over real TLS 1.3 v2 network session
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("and-srv-s12", "SrvS12", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true) },
            resumeStore = store
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        val out = V2TransferEngine.runV2ResumeFile(
            handle = ClientResumeHandleV2("tx-and-s12", rec.resumeToken, manifestSha, "127.0.0.1", port, "SrvS12", srvId.fingerprintHex, listOf(LocalFileSource(srcFile) to entry)),
            fileIndex = 0,
            local = LocalIdentity("and-cli-s12", "CliS12", DeviceType.ANDROID, 54350, cliId.fingerprintHex, true),
            clientIdentity = cliId,
            cancelHandle = TransferCancelHandle(),
            onEvent = {}
        )
        assertEquals("err=${out.errorMessage}", V2TransferState.COMPLETED, out.finalState)
        assertEquals(sha256Hex(payload), sha256Hex(File(dstDir, "multihop.bin").readBytes()))

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }

    @Test
    fun scenario13CancelDuringResumeIsCleanAndNeverCommitsPartial(): Unit = runBlocking {
        val srcDir = makeTempDir("s13-src")
        val dstDir = makeTempDir("s13-dst")
        val srvId = FerrashTls.generateIdentity("and-srv-s13")
        val cliId = FerrashTls.generateIdentity("and-cli-s13")

        val payload = ByteArray(12 * 1024 * 1024) { i -> (i % 251).toByte() }
        val srcFile = File(srcDir, "cancel_resume.bin").apply { writeBytes(payload) }
        val entry = FileEntryV2(0, "cancel_resume.bin", payload.size.toLong(), null)
        val manifestSha = FerrashProtocolV2.computeManifestSha256(listOf(entry))
        val store = ResumeStore(File(dstDir, ".resume"))
        val rec = store.createSession(cliId.fingerprintHex, "tx-and-s13", manifestSha, ConflictResolution.RENAME, listOf(Triple(0, entry.name, null to entry.sizeBytes)))
        File(rec.files.first().tempPartPath).writeBytes(payload.copyOfRange(0, 512 * 1024))

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("and-srv-s13", "SrvS13", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true) },
            resumeStore = store
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        val cancelHandle = TransferCancelHandle()
        val canceller = launch {
            delay(2)
            cancelHandle.cancel()
        }
        val out = V2TransferEngine.runV2ResumeFile(
            handle = ClientResumeHandleV2("tx-and-s13", rec.resumeToken, manifestSha, "127.0.0.1", port, "SrvS13", srvId.fingerprintHex, listOf(LocalFileSource(srcFile) to entry)),
            fileIndex = 0,
            local = LocalIdentity("and-cli-s13", "CliS13", DeviceType.ANDROID, 54360, cliId.fingerprintHex, true),
            clientIdentity = cliId,
            cancelHandle = cancelHandle,
            preferredChunkBytes = 64 * 1024,
            onEvent = {}
        )
        canceller.join()

        assertEquals("expected CANCELLED, got ${out.finalState} (${out.errorMessage})", V2TransferState.CANCELLED, out.finalState)
        assertFalse("Cancelled resume must NEVER commit partial as complete", File(dstDir, "cancel_resume.bin").exists())

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }

    @Test
    fun scenario17LegacyV1CompatAndResumeDiagnosticsDifferentiation(): Unit = runBlocking {
        // 1. Verify all 10 required resume/transfer error types are cleanly differentiated (never hidden as Device unreachable)
        val cases = listOf(
            Triple(FerrashErrorCode.TRANSFER_INTERRUPTED, "Socket dropped", DiagnosticErrorCode.TRANSFER_INTERRUPTED),
            Triple(FerrashErrorCode.RESUME_TOKEN_INVALID, "Unknown session", DiagnosticErrorCode.RESUME_UNAVAILABLE),
            Triple(FerrashErrorCode.RESUME_MANIFEST_MISMATCH, "Source file changed size", DiagnosticErrorCode.RESUME_SOURCE_CHANGED),
            Triple(FerrashErrorCode.RESUME_PREFIX_MISMATCH, "Partial file is missing on disk.", DiagnosticErrorCode.RESUME_PARTIAL_MISSING),
            Triple(FerrashErrorCode.RESUME_PREFIX_MISMATCH, "Prefix SHA-256 mismatch", DiagnosticErrorCode.RESUME_PARTIAL_CORRUPTED),
            Triple(FerrashErrorCode.RESUME_PREFIX_MISMATCH, "Invalid resume offset (999999 B)", DiagnosticErrorCode.RESUME_INVALID_OFFSET),
            Triple(FerrashErrorCode.INSUFFICIENT_STORAGE, "Disk full", DiagnosticErrorCode.TX_INSUFFICIENT_STORAGE),
            Triple(FerrashErrorCode.STORAGE_IO_ERROR, "Permission denied opening file", DiagnosticErrorCode.TX_FILE_PERMISSION_FAILED),
            Triple(FerrashErrorCode.RESUME_EXPIRED, "Session expired after 24h", DiagnosticErrorCode.RESUME_EXPIRED),
            Triple(FerrashErrorCode.UNSUPPORTED_VERSION, "Peer does not support ferrash/2", DiagnosticErrorCode.HS_INVALID_PROTOCOL_VERSION)
        )

        for ((code, msg, expected) in cases) {
            val mapped = ConnectionDiagnostics.fromFerrashErrorCode(code, msg)
            assertEquals("Failed mapping for $code / '$msg'", expected, mapped)
            for (lang in listOf(AppLanguage.ENGLISH, AppLanguage.INDONESIAN)) {
                val diag = ConnectionDiagnostics.buildDiagnostic(
                    lang = lang,
                    connectionId = "test",
                    deviceId = "dev-1",
                    deviceName = "Laptop",
                    errorCode = mapped,
                    technical = TechnicalDiagnosticDetails(),
                    rawTechnicalError = msg
                )
                assertTrue(diag.title.isNotBlank())
                assertTrue(diag.suggestedAction.isNotBlank())
                assertFalse("Must not hide $expected behind Device unreachable", "unreachable" in diag.title.lowercase())
            }
        }

        // 2. Verify legacy v1 client TransferSender works cleanly against dual-protocol server (no v2 resume frames sent)
        val srcDir = makeTempDir("s17-src")
        val dstDir = makeTempDir("s17-dst")
        val srvId = FerrashTls.generateIdentity("and-srv-s17")
        val cliId = FerrashTls.generateIdentity("and-cli-s17")
        val trusted = listOf(TrustedDevice("and-cli-s17", "LegacyCli", DeviceType.ANDROID, cliId.fingerprintHex))

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("and-srv-s17", "DualSrv", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true, trustedDevices = trusted) },
            resumeStore = ResumeStore(File(dstDir, ".resume"))
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        val srcFile = File(srcDir, "v1_only.txt").apply { writeText("hello from v1 peer") }
        val completed = CompletableDeferred<Boolean>()
        TransferSender.runSendTransfer(
            req = SendTransferRequest(
                transferId = "tx-and-s17-v1",
                targetHost = "127.0.0.1",
                targetPort = port,
                targetName = "DualSrv",
                expectedFingerprint = srvId.fingerprintHex,
                files = listOf(LocalFileSource(srcFile)),
                local = LocalIdentity("and-cli-s17", "LegacyCli", DeviceType.ANDROID, 54370, cliId.fingerprintHex, true),
                clientIdentity = cliId
            ),
            cancelHandle = TransferCancelHandle()
        ) { ev ->
            if (ev is TransferEvent.Completed) completed.complete(true)
            if (ev is TransferEvent.Failed) completed.complete(false)
        }
        assertTrue(withTimeout(5_000) { completed.await() })
        assertEquals("hello from v1 peer", File(dstDir, "v1_only.txt").readText())

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }

    @Test
    fun manualPauseKeepsPartialAndResumesToExactSha256(): Unit = runBlocking {
        val srcDir = makeTempDir("pause-src")
        val dstDir = makeTempDir("pause-dst")
        val outDir = makeTempDir("pause-out")
        val srvId = FerrashTls.generateIdentity("and-srv-pause")
        val cliId = FerrashTls.generateIdentity("and-cli-pause")
        val trusted = listOf(TrustedDevice("and-cli-pause", "CliPause", DeviceType.ANDROID, cliId.fingerprintHex))

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("and-srv-pause", "SrvPause", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true, trustedDevices = trusted) },
            resumeStore = ResumeStore(File(dstDir, ".resume"))
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        val payload = ByteArray(8 * 1024 * 1024) { i -> ((i * 23 + 9) % 251).toByte() }
        val srcFile = File(srcDir, "pause_resume.bin").apply { writeBytes(payload) }
        val outboundStore = OutboundResumeStore(outDir)
        val cancelHandle = TransferCancelHandle()
        val pausedEvent = CompletableDeferred<TransferEvent.Interrupted>()

        val sendJob = launch {
            V2TransferEngine.runV2SendTransfer(
                req = SendTransferRequest(
                    transferId = "tx-manual-pause",
                    targetHost = "127.0.0.1",
                    targetPort = port,
                    targetName = "SrvPause",
                    expectedFingerprint = srvId.fingerprintHex,
                    files = listOf(LocalFileSource(srcFile)),
                    local = LocalIdentity("and-cli-pause", "CliPause", DeviceType.ANDROID, 54380, cliId.fingerprintHex, true),
                    clientIdentity = cliId
                ),
                cancelHandle = cancelHandle,
                preferredChunkBytes = 64 * 1024,
                outboundStore = outboundStore,
                targetDeviceId = "and-srv-pause",
                candidateIps = listOf("127.0.0.1"),
                sourceDescriptors = listOf(
                    PersistedOutboundFile(0, srcFile.absolutePath, false, "pause_resume.bin", null, payload.size.toLong(), false)
                ),
                onEvent = { ev ->
                    if (ev is TransferEvent.Progress && ev.update.transferredBytes >= 512 * 1024L) {
                        cancelHandle.requestPause()
                    }
                    if (ev is TransferEvent.Interrupted && ev.isPaused) {
                        pausedEvent.complete(ev)
                    }
                }
            )
        }
        sendJob.join()

        val paused = withTimeout(5_000) { pausedEvent.await() }
        assertTrue("Paused transfer must be resumable", paused.canResume)
        assertTrue("Paused transfer should have sent partial bytes", paused.transferredBytes > 0L)
        assertFalse("Partial file must NOT be committed yet", File(dstDir, "pause_resume.bin").exists())

        val persisted = outboundStore.get("tx-manual-pause")
        assertNotNull("OutboundResumeStore must keep paused record", persisted)
        assertEquals(OutboundResumeStatus.PAUSED, persisted!!.status)

        // Now resume from the paused offset and verify exact full SHA-256!
        val entry = FileEntryV2(0, "pause_resume.bin", payload.size.toLong(), null)
        val resumeOut = V2TransferEngine.runV2ResumeFile(
            handle = ClientResumeHandleV2(
                transferId = persisted.transferId,
                resumeToken = persisted.resumeToken,
                manifestSha256 = persisted.manifestSha256,
                targetHost = "127.0.0.1",
                targetPort = port,
                targetName = "SrvPause",
                expectedFingerprint = srvId.fingerprintHex,
                files = listOf(LocalFileSource(srcFile) to entry)
            ),
            fileIndex = 0,
            local = LocalIdentity("and-cli-pause", "CliPause", DeviceType.ANDROID, 54380, cliId.fingerprintHex, true),
            clientIdentity = cliId,
            cancelHandle = TransferCancelHandle(),
            outboundStore = outboundStore,
            onEvent = {}
        )

        assertEquals("resume err=${resumeOut.errorMessage}", V2TransferState.COMPLETED, resumeOut.finalState)
        assertNull("Completed transfer removed from outboundStore", outboundStore.get("tx-manual-pause"))
        assertEquals(sha256Hex(payload), sha256Hex(File(dstDir, "pause_resume.bin").readBytes()))

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
        outDir.deleteRecursively()
    }
}
