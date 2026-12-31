package com.ferrash.app

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.IncomingFileItem
import com.ferrash.app.domain.IncomingTransferRequest
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashProtocolV2
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.FileEntryV2
import com.ferrash.app.network.IdentityKeyWrapper
import com.ferrash.app.network.IdentityStorageException
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.MsgTypeV2
import com.ferrash.app.network.ProtocolException
import com.ferrash.app.network.ProtocolMessage
import com.ferrash.app.network.ProtocolV2Constants
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.network.TransferFileMeta
import com.ferrash.app.network.V2FrameBody
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.IncomingApproval
import com.ferrash.app.transfer.IncomingOfferPayload
import com.ferrash.app.transfer.ReceivePolicy
import com.ferrash.app.transfer.ResumeStore
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.TransferReceiver
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/**
 * Phase 1 Security Remediation Regression Tests (Android: F1, F3 parity, F4, F5, F7).
 */
class SecurityPhase1Test {

    @Test
    fun f1_v1OfferSizeOverflow_2x2pow62_and_LongMaxValue_rejectedBeforeApproval() {
        val halfOverflow = 1L shl 62 // 2 * 2^62 wraps to Long.MIN_VALUE (-9223372036854775808)

        // 1. validateMessage rejects 2 x 2^62
        val offerWrap = ProtocolMessage.TransferOffer(
            transferId = "tx-f1-and-wrap",
            senderId = "attacker-01",
            senderName = "Attacker",
            senderType = DeviceType.WINDOWS,
            protocolVersion = "1.0",
            files = listOf(
                TransferFileMeta("a.bin", halfOverflow),
                TransferFileMeta("b.bin", halfOverflow)
            )
        )
        try {
            FerrashProtocol.validateMessage(offerWrap)
            fail("Expected ProtocolException for 2 x 2^62 overflow offer")
        } catch (_: ProtocolException) {
            // Expected
        }

        // 2. validateMessage rejects single Long.MAX_VALUE file
        val offerMax = ProtocolMessage.TransferOffer(
            transferId = "tx-f1-and-max",
            senderId = "attacker-01",
            senderName = "Attacker",
            senderType = DeviceType.WINDOWS,
            protocolVersion = "1.0",
            files = listOf(TransferFileMeta("max.bin", Long.MAX_VALUE))
        )
        try {
            FerrashProtocol.validateMessage(offerMax)
            fail("Expected ProtocolException for Long.MAX_VALUE file offer")
        } catch (_: ProtocolException) {
            // Expected
        }

        // 3. TransferStorage.checkSufficientStorage rejects negative & Long.MAX_VALUE
        val tmpDir = Files.createTempDirectory("ferrash-f1-store").toFile()
        try {
            val storage = DirectoryTransferStorage(tmpDir)
            for (badSize in listOf(-1L, Long.MIN_VALUE, Long.MAX_VALUE)) {
                try {
                    storage.checkSufficientStorage(badSize)
                    fail("Expected INSUFFICIENT_STORAGE for $badSize")
                } catch (e: com.ferrash.app.network.FerrashProtocolV2Exception) {
                    assertEquals(FerrashErrorCode.INSUFFICIENT_STORAGE, e.errorCode)
                }
            }
        } finally {
            tmpDir.deleteRecursively()
        }

        // 4. IncomingTransferRequest.totalBytes saturates cleanly instead of wrapping negative
        val uiReq = IncomingTransferRequest(
            id = "tx-ui",
            senderName = "Peer",
            senderType = DeviceType.WINDOWS,
            senderIp = "127.0.0.1",
            senderFingerprintShort = "UNVERIFIED",
            files = listOf(
                IncomingFileItem("a.bin", halfOverflow),
                IncomingFileItem("b.bin", halfOverflow)
            )
        )
        assertEquals(Long.MAX_VALUE, uiReq.totalBytes)
    }

    @Test
    fun f3_reservedFerrashTempNameRejected() {
        assertFalse(ProtocolConstants.isSafeFileName(".ferrash-0123456789abcdef-0.part"))
        assertFalse(ProtocolConstants.isSafeFileName(".FERRASH-test.PART"))
        assertTrue(ProtocolConstants.isSafeFileName("archive.part"))
    }

    @Test
    fun f4_v1UnauthenticatedOfferDisplaysUnverifiedNotClaimedFingerprint() = runBlocking {
        val dstDir = Files.createTempDirectory("ferrash-f4-and").toFile()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val srvId = FerrashTls.generateIdentity("and-f4-srv")
        val trustedFp = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        val events = Channel<TransferEvent>(Channel.UNLIMITED)
        val boundPort = CompletableDeferred<Int>()

        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("and-f4-srv", "AndroidF4", DeviceType.ANDROID, 0, srvId.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                if (ev is ConnectionEvent.ListenerStarted && !boundPort.isCompleted) boundPort.complete(ev.port)
            },
            onTransferEvent = { ev -> events.trySend(ev) },
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = false, trustedDevices = emptyList()) },
            resumeStore = ResumeStore(File(dstDir, "resume"))
        )
        try {
            server.start(srvId, 0)
            val port = withTimeout(5_000) { boundPort.await() }

            // Connect WITHOUT client certificate (unauthenticated v1 sender) spoofing trustedFp in JSON.
            val conn = FerrashTls.connectTls(
                host = "127.0.0.1",
                port = port,
                connectTimeoutMs = 4_000,
                handshakeTimeoutMs = 4_000,
                expectedFingerprint = srvId.fingerprintHex,
                clientIdentity = null,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V1)
            )
            conn.socket.use { sock ->
                val input = DataInputStream(BufferedInputStream(sock.inputStream))
                val output = BufferedOutputStream(sock.outputStream)
                FerrashProtocol.writeJsonFrame(
                    output,
                    ProtocolMessage.TransferOffer(
                        transferId = "tx-f4-spoof",
                        senderId = "trusted-win",
                        senderName = "TrustedPC",
                        senderType = DeviceType.WINDOWS,
                        protocolVersion = "1.0",
                        senderFingerprint = trustedFp,
                        files = listOf(TransferFileMeta("hello.txt", 12L))
                    )
                )

                val offerEv = withTimeout(5_000) {
                    var found: TransferEvent.IncomingOffer? = null
                    while (found == null) {
                        val ev = events.receive()
                        if (ev is TransferEvent.IncomingOffer) found = ev
                    }
                    found
                }
                assertEquals(
                    "UNVERIFIED",
                    offerEv.handle.request.senderFingerprintShort
                )
                assertEquals(null, offerEv.handle.request.authenticatedFingerprint)
                offerEv.handle.decision.complete(
                    IncomingApproval(accepted = false, conflictResolution = ConflictResolution.RENAME)
                )
                val reply = FerrashProtocol.readJsonFrame(input)
                assertTrue(reply is ProtocolMessage.TransferDecision && !reply.accepted)
            }
        } finally {
            server.stop()
            scope.cancel()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun f5_v2PaginatedManifestEntryAmplificationRejectedOnOffendingPage() = runBlocking {
        val dstDir = Files.createTempDirectory("ferrash-f5-and").toFile()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val srvId = FerrashTls.generateIdentity("and-f5-srv")
        val cliId = FerrashTls.generateIdentity("win-f5-cli")
        val boundPort = CompletableDeferred<Int>()

        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("and-f5-srv", "AndroidF5", DeviceType.ANDROID, 0, srvId.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                if (ev is ConnectionEvent.ListenerStarted && !boundPort.isCompleted) boundPort.complete(ev.port)
            },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = false, trustedDevices = emptyList()) },
            resumeStore = ResumeStore(File(dstDir, "resume"))
        )
        try {
            server.start(srvId, 0)
            val port = withTimeout(5_000) { boundPort.await() }
            val conn = FerrashTls.connectTls(
                host = "127.0.0.1",
                port = port,
                connectTimeoutMs = 4_000,
                handshakeTimeoutMs = 4_000,
                expectedFingerprint = srvId.fingerprintHex,
                clientIdentity = cliId,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V2)
            )
            conn.socket.use { sock ->
                val input = DataInputStream(BufferedInputStream(sock.inputStream))
                val output = BufferedOutputStream(sock.outputStream)
                val scratch = ByteArray(ProtocolV2Constants.DEFAULT_CHUNK_BYTES)

                FerrashProtocolV2.writeJsonFrame(
                    output, MsgTypeV2.SESSION_HELLO, 0, 0L, 1L,
                    V2FrameBody.SessionHello(
                        protocolMinor = 0,
                        deviceId = "win-f5-cli",
                        deviceName = "WinF5",
                        deviceType = DeviceType.WINDOWS,
                        listenPort = 53317,
                        clientNonce = "0".repeat(64),
                        minChunkBytes = ProtocolV2Constants.MIN_CHUNK_BYTES,
                        preferredChunkBytes = ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                        maxChunkBytes = ProtocolV2Constants.MAX_CHUNK_BYTES
                    )
                )
                val ack = FerrashProtocolV2.readFrameInto(input, scratch, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
                assertTrue(ack.body is V2FrameBody.SessionAck)

                // Declare totalFiles=2 across 2 pages, then pack 5 entries into page 0.
                FerrashProtocolV2.writeJsonFrame(
                    output, MsgTypeV2.TRANSFER_OFFER, 0, 1L, 2L,
                    V2FrameBody.TransferOffer(
                        transferId = "tx-f5-and-amp",
                        totalFiles = 2,
                        totalBytes = 50L,
                        hashAlg = "sha256",
                        manifestSha256 = "a".repeat(64),
                        manifestPages = 2,
                        files = emptyList()
                    )
                )
                FerrashProtocolV2.writeJsonFrame(
                    output, MsgTypeV2.MANIFEST_PAGE, 0, 1L, 3L,
                    V2FrameBody.ManifestPage(
                        transferId = "tx-f5-and-amp",
                        pageIndex = 0,
                        totalPages = 2,
                        files = (0 until 5).map { i -> FileEntryV2(i, "f$i.txt", 10L, null) }
                    )
                )

                val errFrame = FerrashProtocolV2.readFrameInto(input, scratch, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
                val errBody = errFrame.body as? V2FrameBody.Error
                assertNotNull("Expected immediate Error frame on offending page 0", errBody)
                assertEquals(FerrashErrorCode.MALFORMED_FRAME.code, errBody!!.errorCode)
            }
        } finally {
            server.stop()
            scope.cancel()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun f7_androidKeystoreWrapFailureIsFailClosedAndLegacyMigrationWarns() {
        val dir = Files.createTempDirectory("ferrash-f7").toFile()
        try {
            val ksFile = File(dir, "ferrash_identity.p12")
            val encFile = File(dir, "ferrash_identity.p12.enc")

            val failingWrapper = object : IdentityKeyWrapper {
                override fun isAvailable(): Boolean = true
                override fun wrap(plaintext: ByteArray): ByteArray {
                    throw RuntimeException("Simulated TEE Keystore failure")
                }
                override fun unwrap(blob: ByteArray): ByteArray {
                    throw RuntimeException("Simulated TEE Keystore failure")
                }
            }

            // 1. Fresh generation with requireEncryption=true and failing wrapper MUST fail-closed (no plaintext file!)
            try {
                FerrashTls.loadOrGenerateIdentity(
                    deviceId = "and-f7-1",
                    keyStoreFile = ksFile,
                    requireEncryption = true,
                    keyWrapper = failingWrapper
                )
                fail("Expected IdentityStorageException.KeystoreUnavailable on wrap failure")
            } catch (_: IdentityStorageException.KeystoreUnavailable) {
                // Expected
            }
            assertFalse("Plaintext .p12 MUST NOT be created on wrap failure", ksFile.exists())
            assertFalse("Encrypted .enc MUST NOT be created on wrap failure", encFile.exists())

            // 2. Reset with failing wrapper MUST also fail-closed and not leave plaintext.
            try {
                FerrashTls.resetAndRegenerateIdentity(
                    deviceId = "and-f7-1",
                    keyStoreFile = ksFile,
                    requireEncryption = true,
                    keyWrapper = failingWrapper
                )
                fail("Expected IdentityStorageException.KeystoreUnavailable on reset wrap failure")
            } catch (_: IdentityStorageException.KeystoreUnavailable) {
                // Expected
            }
            assertFalse(ksFile.exists())

            // 3. Valid legacy plaintext identity still loads, and failed migration triggers warning callback.
            val legacyId = FerrashTls.loadOrGenerateIdentity(
                deviceId = "and-f7-legacy",
                keyStoreFile = ksFile,
                requireEncryption = false
            )
            assertTrue(ksFile.exists())

            var warningMsg: String? = null
            val reloadedLegacy = FerrashTls.loadOrGenerateIdentity(
                deviceId = "and-f7-legacy",
                keyStoreFile = ksFile,
                requireEncryption = true,
                keyWrapper = failingWrapper,
                onLegacyMigrationWarning = { warningMsg = it }
            )
            assertEquals(legacyId.fingerprintHex, reloadedLegacy.fingerprintHex)
            assertNotNull("Failed legacy migration must surface warning, never swallow silently", warningMsg)

            // 4. Working AES-256-GCM wrapper migrates legacy plaintext -> .enc and deletes plaintext .p12.
            val aesKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            val workingWrapper = object : IdentityKeyWrapper {
                override fun isAvailable(): Boolean = true
                override fun wrap(plaintext: ByteArray): ByteArray {
                    val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
                    val c = Cipher.getInstance("AES/GCM/NoPadding")
                    c.init(Cipher.ENCRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
                    return iv + c.doFinal(plaintext)
                }
                override fun unwrap(blob: ByteArray): ByteArray {
                    val iv = blob.copyOfRange(0, 12)
                    val ct = blob.copyOfRange(12, blob.size)
                    val c = Cipher.getInstance("AES/GCM/NoPadding")
                    c.init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
                    return c.doFinal(ct)
                }
            }
            var migrationWarnAfterFix: String? = null
            val migrated = FerrashTls.loadOrGenerateIdentity(
                deviceId = "and-f7-legacy",
                keyStoreFile = ksFile,
                requireEncryption = true,
                keyWrapper = workingWrapper,
                onLegacyMigrationWarning = { migrationWarnAfterFix = it }
            )
            assertEquals(legacyId.fingerprintHex, migrated.fingerprintHex)
            assertEquals(null, migrationWarnAfterFix)
            assertTrue(encFile.exists())
            assertFalse("Legacy plaintext file must be removed after verified migration", ksFile.exists())
        } finally {
            dir.deleteRecursively()
        }
    }
}
