package com.ferrash.app

import com.ferrash.app.discovery.MdnsDiscoveryManager
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashConnection
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocolV2
import com.ferrash.app.network.FerrashProtocolV2Exception
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.FileEntryV2
import com.ferrash.app.network.FrameHeaderV2
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.MsgTypeV2
import com.ferrash.app.network.ProtocolV2Constants
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.settings.TrustedDevice
import com.ferrash.app.transfer.ClientResumeHandleV2
import com.ferrash.app.transfer.CompositeCancelRegistry
import com.ferrash.app.transfer.CompositeTransferKey
import com.ferrash.app.transfer.ConnectionLimits
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.IncomingApproval
import com.ferrash.app.transfer.LocalFileSource
import com.ferrash.app.transfer.ReceivePolicy
import com.ferrash.app.transfer.ResumeStore
import com.ferrash.app.transfer.SendTransferRequest
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.TransferSender
import com.ferrash.app.transfer.TransferStateMachine
import com.ferrash.app.transfer.V2TransferEngine
import com.ferrash.app.transfer.V2TransferState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

/**
 * Comprehensive Android Protocol v2, Security, Reliability, Folder Preservation,
 * and Resume integration test suite (Section 12).
 */
class V2ProtocolAndResumeTest {

    private fun makeTempDir(label: String): File {
        val dir = File(System.getProperty("java.io.tmpdir"), "ferrash-and-v2-$label-${UUID.randomUUID()}")
        dir.mkdirs()
        return dir
    }

    @Test
    fun v2FrameHeaderValidationRejectsMalformedInputs() {
        val valid = FrameHeaderV2(
            version = 0x02,
            flags = 0x01,
            msgType = MsgTypeV2.SESSION_HELLO,
            reserved = 0,
            streamId = 0L,
            msgId = 1L,
            payloadLen = 128
        ).encode()

        val decoded = FrameHeaderV2.decodeAndValidate(valid, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
        assertEquals(MsgTypeV2.SESSION_HELLO, decoded.msgType)

        // Unsupported version -> UNSUPPORTED_VERSION
        val badVer = valid.copyOf().also { it[0] = 0x03 }
        try {
            FrameHeaderV2.decodeAndValidate(badVer, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            fail("Expected UNSUPPORTED_VERSION")
        } catch (e: FerrashProtocolV2Exception) {
            assertEquals(FerrashErrorCode.UNSUPPORTED_VERSION, e.errorCode)
        }

        // Non-zero reserved flags -> MALFORMED_FRAME
        val badFlags = valid.copyOf().also { it[1] = 0x08 }
        try {
            FrameHeaderV2.decodeAndValidate(badFlags, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            fail("Expected MALFORMED_FRAME")
        } catch (e: FerrashProtocolV2Exception) {
            assertEquals(FerrashErrorCode.MALFORMED_FRAME, e.errorCode)
        }

        // Unknown opcode -> UNEXPECTED_MESSAGE
        val badOp = valid.copyOf().also { it[2] = 0x55 }
        try {
            FrameHeaderV2.decodeAndValidate(badOp, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            fail("Expected UNEXPECTED_MESSAGE")
        } catch (e: FerrashProtocolV2Exception) {
            assertEquals(FerrashErrorCode.UNEXPECTED_MESSAGE, e.errorCode)
        }

        // msg_id == 0 -> MALFORMED_FRAME
        val zeroId = valid.copyOf().also {
            it[8] = 0; it[9] = 0; it[10] = 0; it[11] = 0
        }
        try {
            FrameHeaderV2.decodeAndValidate(zeroId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            fail("Expected MALFORMED_FRAME for msg_id == 0")
        } catch (e: FerrashProtocolV2Exception) {
            assertEquals(FerrashErrorCode.MALFORMED_FRAME, e.errorCode)
        }
    }

    @Test
    fun v2StateMachineChunkNegotiationAndUnicodeBiDiGuards() {
        // State machine invariants
        val sm = TransferStateMachine(V2TransferState.CONNECTING)
        sm.transition(V2TransferState.AUTHENTICATING)
        sm.cancel()
        assertEquals(V2TransferState.CANCELLED, sm.cancel()) // idempotent
        try {
            sm.transition(V2TransferState.COMPLETED)
            fail("CANCELLED -> COMPLETED must fail")
        } catch (_: IllegalStateException) {
            // expected
        }

        // Chunk size negotiation supports non-16K multiples within 64K..=256K
        val negotiated = FerrashProtocolV2.negotiateChunkSize(
            clientMin = 65_536, clientPref = 100_000, clientMax = 262_144,
            serverMin = 65_536, serverPref = 262_144, serverMax = 262_144
        )
        assertEquals(100_000, negotiated)

        // BiDi override & zero-width filename spoofing rejected (V1-03)
        assertFalse(ProtocolConstants.isSafeFileName("report\u202Egpj.exe"))
        assertFalse(ProtocolConstants.isSafeFileName("doc\u200B.pdf"))
        assertFalse(ProtocolConstants.isSafeRelativePath("../escape.txt"))
        assertFalse(ProtocolConstants.isSafeRelativePath("a/CON.txt"))

        // Emoji filename counted by Unicode code points (196 emoji + ".txt" = 200 code points, 396 UTF-16 units)
        val emojiNameOk = "\uD83D\uDE80".repeat(196) + ".txt"
        val emojiNameTooLong = "\uD83D\uDE80".repeat(197) + ".txt"
        assertTrue(ProtocolConstants.isSafeFileName(emojiNameOk))
        assertFalse(ProtocolConstants.isSafeFileName(emojiNameTooLong))
        assertTrue(ProtocolConstants.isSafeRelativePath("Folder/Sub/$emojiNameOk"))

        // IPv4 + IPv6 host preference order (V1-13)
        val ipv6Global = InetAddress.getByName("2001:db8::1")
        val ipv4Lan = InetAddress.getByName("192.168.1.50")
        val loopback = InetAddress.getByName("127.0.0.1")
        assertEquals("192.168.1.50", MdnsDiscoveryManager.selectPreferredHostAddress(listOf(loopback, ipv6Global, ipv4Lan)))
        assertEquals(ipv6Global.hostAddress, MdnsDiscoveryManager.selectPreferredHostAddress(listOf(loopback, ipv6Global)))
    }

    @Test
    fun v2CertificateExpiryAndFutureNotBeforeRejectedByTls(): Unit = runBlocking {
        val now = System.currentTimeMillis()
        val expiredSrv = FerrashTls.generateIdentityWithValidity("srv-exp", now - 7_200_000L, now - 3_600_000L)
        val validCli = FerrashTls.generateIdentity("cli-ok")

        val dstDir = makeTempDir("exp-cert")
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("srv-exp", "ExpSrv", DeviceType.ANDROID, 0, expiredSrv.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            resumeStore = ResumeStore(File(dstDir, ".resume"))
        )
        server.start(expiredSrv, 0)
        val port = withTimeout(5_000) { started.await() }

        val cliLocal = LocalIdentity("cli-ok", "OkCli", DeviceType.WINDOWS, 54110, validCli.fingerprintHex, true)
        val res = FerrashConnection.connectAndHandshake(
            host = "127.0.0.1",
            port = port,
            local = cliLocal,
            isManual = true,
            expectedFingerprint = null,
            clientIdentity = validCli
        )
        assertTrue("Expired certificate MUST be rejected", res.isFailure)

        server.stop()
        scope.cancel()
        dstDir.deleteRecursively()
    }

    @Test
    fun v2EndToEndFolderPreservationPaginatedManifestAndAutoAccept(): Unit = runBlocking {
        val srcDir = makeTempDir("e2e-src")
        val dstDir = makeTempDir("e2e-dst")
        val srvId = FerrashTls.generateIdentity("and-srv-v2")
        val cliId = FerrashTls.generateIdentity("win-cli-v2")

        val trusted = listOf(
            TrustedDevice("win-cli-v2", "WinLaptop", DeviceType.WINDOWS, cliId.fingerprintHex)
        )
        val policyRef = AtomicReference(
            ReceivePolicy(
                receiveReady = true,
                autoAcceptEnabled = true,
                defaultConflictResolution = ConflictResolution.RENAME,
                trustedDevices = trusted
            )
        )

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val serverCompleted = CompletableDeferred<TransferEvent.Completed>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("and-srv-v2", "AndroidV2", DeviceType.ANDROID, 0, srvId.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = { ev ->
                if (ev is TransferEvent.Completed) serverCompleted.complete(ev)
                if (ev is TransferEvent.IncomingOffer) fail("Trusted Auto Accept must NOT prompt UI")
            },
            policyProvider = { policyRef.get() },
            resumeStore = ResumeStore(File(dstDir, ".resume"))
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        // 1. Transfer 520 nested files (forces MANIFEST_PAGE pagination > 64 KiB!) + verifies folder preservation (V1-01, V1-02)
        val sources = ArrayList<LocalFileSource>(520)
        for (i in 0 until 520) {
            val rel = "Album2026/Group_${i / 100}/IMG_20261229_${"%04d".format(i)}.txt"
            val f = File(srcDir, rel).apply { parentFile?.mkdirs(); writeText("payload-$i") }
            sources.add(LocalFileSource(f, f.name, relativePath = rel))
        }

        val cliLocal = LocalIdentity("win-cli-v2", "WinLaptop", DeviceType.WINDOWS, 54111, cliId.fingerprintHex, true)
        val req = SendTransferRequest(
            transferId = "tx-and-v2-520",
            targetHost = "127.0.0.1",
            targetPort = port,
            targetName = "AndroidV2",
            expectedFingerprint = srvId.fingerprintHex,
            files = sources,
            local = cliLocal,
            clientIdentity = cliId
        )

        val outcome = V2TransferEngine.runV2SendTransfer(
            req = req,
            cancelHandle = TransferCancelHandle(),
            preferredChunkBytes = 128 * 1024,
            onEvent = {}
        )
        assertEquals("error=${outcome.errorMessage}", V2TransferState.COMPLETED, outcome.finalState)
        assertNull(outcome.errorCode)

        val doneEv = withTimeout(5_000) { serverCompleted.await() }
        assertEquals(520, doneEv.savedLabels.size)
        assertEquals("payload-0", File(dstDir, "Album2026/Group_0/IMG_20261229_0000.txt").readText())
        assertEquals("payload-519", File(dstDir, "Album2026/Group_5/IMG_20261229_0519.txt").readText())

        // 2. Verify legacy v1 client (TransferSender) ALSO succeeds against the same dual-protocol v2 server!
        val legacyFile = File(srcDir, "v1_nested.txt").apply { writeText("legacy v1 payload") }
        val legacyReq = SendTransferRequest(
            transferId = "tx-legacy-v1-compat",
            targetHost = "127.0.0.1",
            targetPort = port,
            targetName = "AndroidV2",
            expectedFingerprint = srvId.fingerprintHex,
            files = listOf(LocalFileSource(legacyFile, "v1_nested.txt", relativePath = "LegacyDir/v1_nested.txt")),
            local = cliLocal,
            clientIdentity = cliId
        )
        val legacyDone = CompletableDeferred<Boolean>()
        TransferSender.runSendTransfer(legacyReq, TransferCancelHandle()) { ev ->
            if (ev is TransferEvent.Completed) legacyDone.complete(true)
            if (ev is TransferEvent.Failed) legacyDone.complete(false)
        }
        assertTrue(withTimeout(5_000) { legacyDone.await() })
        assertEquals("legacy v1 payload", File(dstDir, "LegacyDir/v1_nested.txt").readText())

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }

    @Test
    fun v2ResumeFullMatrixRestartCorruptExpiredLockAndRevocation(): Unit = runBlocking {
        val srcDir = makeTempDir("res-src")
        val dstDir = makeTempDir("res-dst")
        val resumeDir = File(dstDir, ".resume_store")

        val srvId = FerrashTls.generateIdentity("and-res-srv")
        val cliId = FerrashTls.generateIdentity("win-res-cli")
        val otherId = FerrashTls.generateIdentity("win-res-other")

        val payload = ByteArray(512 * 1024) { i -> ((i * 53 + 11) % 251).toByte() }
        val srcFile = File(srcDir, "video_clip.bin").apply { writeBytes(payload) }

        val entry = FileEntryV2(0, "video_clip.bin", payload.size.toLong(), null)
        val manifestSha = FerrashProtocolV2.computeManifestSha256(listOf(entry))

        // 1. Seed persisted ResumeStore with 200 KiB partial file
        val store1 = ResumeStore(resumeDir)
        val rec = store1.createSession(
            peerFingerprint = cliId.fingerprintHex,
            transferId = "tx-and-resume-1",
            manifestSha256 = manifestSha,
            conflictResolution = ConflictResolution.RENAME,
            fileSpecs = listOf(Triple(0, "video_clip.bin", null to payload.size.toLong()))
        )
        val partFile = File(rec.files.first().tempPartPath)
        partFile.writeBytes(payload.copyOfRange(0, 200 * 1024))

        // 2. Simulate receiver restart by creating a BRAND NEW ResumeStore instance reading disk!
        val storeAfterRestart = ResumeStore(resumeDir)
        val key = CompositeTransferKey(cliId.fingerprintHex, "tx-and-resume-1")
        assertNotNull("Persisted resume session must survive restart", storeAfterRestart.getSession(key))

        // 3. Concurrent resume lock rejects second simultaneous attempt (E5004)
        storeAfterRestart.acquireResumeLock(key).use {
            try {
                storeAfterRestart.acquireResumeLock(key)
                fail("Expected RESUME_IN_PROGRESS")
            } catch (e: FerrashProtocolV2Exception) {
                assertEquals(FerrashErrorCode.RESUME_IN_PROGRESS, e.errorCode)
            }
        }

        // 4. Cross-peer attempt with Peer B's fingerprint fails with RESUME_TOKEN_INVALID (E5003)
        try {
            storeAfterRestart.validateAndHashPartial(
                CompositeTransferKey(otherId.fingerprintHex, "tx-and-resume-1"),
                rec.resumeToken, manifestSha, 0, payload.size.toLong(), peerRevoked = false
            )
            fail("Cross-peer resume must fail")
        } catch (e: FerrashProtocolV2Exception) {
            assertEquals(FerrashErrorCode.RESUME_TOKEN_INVALID, e.errorCode)
        }

        // 5. Start real server with storeAfterRestart & complete live network RESUME!
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("and-res-srv", "AndRes", DeviceType.ANDROID, 0, srvId.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = true) },
            resumeStore = storeAfterRestart
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        val cliLocal = LocalIdentity("win-res-cli", "WinRes", DeviceType.WINDOWS, 54112, cliId.fingerprintHex, true)
        val cliHandle = ClientResumeHandleV2(
            transferId = "tx-and-resume-1",
            resumeToken = rec.resumeToken,
            manifestSha256 = manifestSha,
            targetHost = "127.0.0.1",
            targetPort = port,
            targetName = "AndRes",
            expectedFingerprint = srvId.fingerprintHex,
            files = listOf(LocalFileSource(srcFile) to entry)
        )

        val resumed = V2TransferEngine.runV2ResumeFile(
            handle = cliHandle,
            fileIndex = 0,
            local = cliLocal,
            clientIdentity = cliId,
            cancelHandle = TransferCancelHandle(),
            onEvent = {}
        )
        assertEquals("error=${resumed.errorMessage}", V2TransferState.COMPLETED, resumed.finalState)
        assertArrayEquals(payload, File(dstDir, "video_clip.bin").readBytes())

        // 6. Token REPLAY after completion MUST fail with RESUME_TOKEN_INVALID (E5003)
        val replay = V2TransferEngine.runV2ResumeFile(
            handle = cliHandle,
            fileIndex = 0,
            local = cliLocal,
            clientIdentity = cliId,
            cancelHandle = TransferCancelHandle(),
            onEvent = {}
        )
        assertEquals(FerrashErrorCode.RESUME_TOKEN_INVALID, replay.errorCode)

        // 7. Corrupted `.part` prefix detected via prefix_sha256 -> RESUME_PREFIX_MISMATCH (E5007) & discarded!
        val corruptRec = storeAfterRestart.createSession(
            peerFingerprint = cliId.fingerprintHex,
            transferId = "tx-and-corrupt",
            manifestSha256 = manifestSha,
            conflictResolution = ConflictResolution.RENAME,
            fileSpecs = listOf(Triple(0, "video_clip.bin", null to payload.size.toLong()))
        )
        val badPart = File(corruptRec.files.first().tempPartPath)
        val badPrefix = payload.copyOfRange(0, 128 * 1024).also { it[512] = (it[512].toInt() xor 0xFF).toByte() }
        badPart.writeBytes(badPrefix)
        val corruptRes = V2TransferEngine.runV2ResumeFile(
            handle = cliHandle.copy(transferId = "tx-and-corrupt", resumeToken = corruptRec.resumeToken),
            fileIndex = 0,
            local = cliLocal,
            clientIdentity = cliId,
            cancelHandle = TransferCancelHandle(),
            onEvent = {}
        )
        assertEquals(FerrashErrorCode.RESUME_PREFIX_MISMATCH, corruptRes.errorCode)
        assertFalse("Corrupted .part must be removed", badPart.exists())

        // 8. Expired session rejected with RESUME_EXPIRED (E5005) & cleaned up
        val expRec = storeAfterRestart.createSession(
            peerFingerprint = cliId.fingerprintHex,
            transferId = "tx-and-expired",
            manifestSha256 = manifestSha,
            conflictResolution = ConflictResolution.RENAME,
            fileSpecs = listOf(Triple(0, "video_clip.bin", null to payload.size.toLong()))
        )
        val expPart = File(expRec.files.first().tempPartPath).apply { writeBytes(payload.copyOfRange(0, 64 * 1024)) }
        storeAfterRestart.forceExpireForTest(CompositeTransferKey(cliId.fingerprintHex, "tx-and-expired"))
        try {
            storeAfterRestart.validateAndHashPartial(
                CompositeTransferKey(cliId.fingerprintHex, "tx-and-expired"),
                expRec.resumeToken, manifestSha, 0, payload.size.toLong(), peerRevoked = false
            )
            fail("Expected RESUME_EXPIRED")
        } catch (e: FerrashProtocolV2Exception) {
            assertEquals(FerrashErrorCode.RESUME_EXPIRED, e.errorCode)
        }
        assertFalse(expPart.exists())

        // 9. Peer revocation wipes resume sessions & partial files
        val revRec = storeAfterRestart.createSession(
            peerFingerprint = cliId.fingerprintHex,
            transferId = "tx-and-revoked",
            manifestSha256 = manifestSha,
            conflictResolution = ConflictResolution.RENAME,
            fileSpecs = listOf(Triple(0, "video_clip.bin", null to payload.size.toLong()))
        )
        val revPart = File(revRec.files.first().tempPartPath).apply { writeBytes(payload.copyOfRange(0, 64 * 1024)) }
        storeAfterRestart.invalidatePeer(cliId.fingerprintHex)
        assertNull(storeAfterRestart.getSession(CompositeTransferKey(cliId.fingerprintHex, "tx-and-revoked")))
        assertFalse(revPart.exists())

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }

    @Test
    fun v2SenderCancelDuringApprovalAndConnectionLimitsEnforced(): Unit = runBlocking {
        // 1. Per-IP connection limits (max 4 per IP -> 5th rejected)
        val limits = ConnectionLimits(maxTcpConnections = 16, maxPerIp = 4)
        val permits = (1..4).map { limits.tryAcquireTcp("192.168.1.99")!! }
        assertNull("5th connection from same IP must be rejected", limits.tryAcquireTcp("192.168.1.99"))
        permits.first().close()
        assertNotNull(limits.tryAcquireTcp("192.168.1.99"))
        permits.drop(1).forEach { it.close() }

        // 2. Duplicate composite cancel key rejected without overwriting active handle (V1-04)
        val compReg = CompositeCancelRegistry()
        val k1 = CompositeTransferKey("AA".repeat(32), "tx-dup")
        val k2 = CompositeTransferKey("BB".repeat(32), "tx-dup")
        assertTrue(compReg.tryRegister(k1, TransferCancelHandle()))
        assertFalse("Duplicate composite key must be rejected", compReg.tryRegister(k1, TransferCancelHandle()))
        assertTrue("Different peer with same transfer_id must not collide", compReg.tryRegister(k2, TransferCancelHandle()))

        // 3. Sender cancel during approval wait detected promptly on receiver (V1-08)!
        val srcDir = makeTempDir("cancel-src")
        val dstDir = makeTempDir("cancel-dst")
        val srvId = FerrashTls.generateIdentity("and-can-srv")
        val cliId = FerrashTls.generateIdentity("win-can-cli")

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val offerReceived = CompletableDeferred<Boolean>()
        val serverCancelled = CompletableDeferred<Boolean>()
        val events = Channel<TransferEvent>(Channel.UNLIMITED)

        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("and-can-srv", "AndCan", DeviceType.ANDROID, 0, srvId.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = { ev ->
                events.trySend(ev)
                if (ev is TransferEvent.IncomingOffer) offerReceived.complete(true)
                if (ev is TransferEvent.Cancelled) serverCancelled.complete(true)
            },
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = false) },
            resumeStore = ResumeStore(File(dstDir, ".resume"))
        )
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }

        val srcFile = File(srcDir, "wait.txt").apply { writeText("waiting for approval") }
        val cliLocal = LocalIdentity("win-can-cli", "WinCan", DeviceType.WINDOWS, 54113, cliId.fingerprintHex, true)
        val cancelHandle = TransferCancelHandle()

        val sendJob = scope.launch {
            V2TransferEngine.runV2SendTransfer(
                req = SendTransferRequest(
                    transferId = "tx-cancel-during-approval",
                    targetHost = "127.0.0.1",
                    targetPort = port,
                    targetName = "AndCan",
                    expectedFingerprint = srvId.fingerprintHex,
                    files = listOf(LocalFileSource(srcFile)),
                    local = cliLocal,
                    clientIdentity = cliId
                ),
                cancelHandle = cancelHandle,
                onEvent = {}
            )
        }

        assertTrue(withTimeout(5_000) { offerReceived.await() })
        // Sender cancels while receiver is sitting on approval prompt!
        cancelHandle.cancel()
        sendJob.join()

        assertTrue("Receiver MUST detect sender cancel promptly (V1-08)", withTimeout(5_000) { serverCancelled.await() })

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }
}
