package com.ferrash.app

import com.ferrash.app.discovery.MdnsDiscoveryManager
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashProtocolV2
import com.ferrash.app.network.FerrashProtocolV2Exception
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.FileEntryV2
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.MsgTypeV2
import com.ferrash.app.network.PairingPayload
import com.ferrash.app.network.ProtocolException
import com.ferrash.app.network.ProtocolV2Constants
import com.ferrash.app.network.StrictJson
import com.ferrash.app.network.V2FrameBody
import com.ferrash.app.transfer.AndroidTransferStorage
import com.ferrash.app.transfer.CompositeTransferKey
import com.ferrash.app.transfer.ConnectionLimits
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.IncomingApproval
import com.ferrash.app.transfer.ReceivePolicy
import com.ferrash.app.transfer.ResumeStore
import com.ferrash.app.transfer.TransferEvent
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.File
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files

/**
 * Phase 2 Security Audit Regression Tests (F8–F15) on Android/Kotlin.
 */
class SecurityPhase2Test {

    @Test
    fun f8_discoveryAddressFilterRejectsPublicAndLoopbackAndCapsCandidates() {
        assertEquals(4, MdnsDiscoveryManager.MAX_CANDIDATE_IPS_PER_DEVICE)
        assertEquals(64, MdnsDiscoveryManager.RESOLVE_QUEUE_CAPACITY)

        // Rejected non-LAN / loopback / SSRF-prone addresses
        for (bad in listOf(
            "127.0.0.1",
            "0.0.0.0",
            "8.8.8.8",
            "1.1.1.1",
            "255.255.255.255",
            "224.0.0.251",
            "::1",
            "::",
            "fe80::1",
            "2001:4860:4860::8888"
        )) {
            assertFalse(
                "Expected $bad to be rejected from discovery",
                MdnsDiscoveryManager.isAllowedDiscoveryAddress(InetAddress.getByName(bad))
            )
        }

        // Allowed LAN / CGNAT / ULA addresses
        for (good in listOf(
            "192.168.1.50",
            "10.0.0.5",
            "172.16.5.1",
            "100.64.1.2",
            "169.254.10.20",
            "fd12:3456:789a::1"
        )) {
            assertTrue(
                "Expected $good to be allowed in discovery",
                MdnsDiscoveryManager.isAllowedDiscoveryAddress(InetAddress.getByName(good))
            )
        }
    }

    @Test
    fun f9_and_f15_v2ServerRejectsPingFloodAndNonMonotonicMsgId(): Unit = runBlocking {
        val tempDir = Files.createTempDirectory("ferrash-p2-f9-f15").toFile()
        val srvIdentity = FerrashTls.generateIdentity("android-srv-p2")
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val boundPortDeferred = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("android-srv-p2", "AndroidSrvP2", DeviceType.ANDROID, 53317, srvIdentity.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(tempDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                if (ev is ConnectionEvent.ListenerStarted && !boundPortDeferred.isCompleted) {
                    boundPortDeferred.complete(ev.port)
                }
            },
            onTransferEvent = {},
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = false) },
            limits = ConnectionLimits(),
            resumeStore = ResumeStore(File(tempDir, ".resume"))
        )
        server.start(srvIdentity, 0)
        val boundPort = withTimeout(5_000L) { boundPortDeferred.await() }

        try {
            // 1. F9: Excessive PING flood is bounded & rejected
            val conn1 = FerrashTls.connectTls(
                host = "127.0.0.1",
                port = boundPort,
                connectTimeoutMs = 3_000,
                handshakeTimeoutMs = 5_000,
                expectedFingerprint = srvIdentity.fingerprintHex,
                clientIdentity = null,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V2)
            )
            try {
                val input = DataInputStream(BufferedInputStream(conn1.socket.inputStream, 64 * 1024))
                val output = BufferedOutputStream(conn1.socket.outputStream, 64 * 1024)
                val scratch = ByteArray(ProtocolV2Constants.MAX_CHUNK_BYTES)

                val hello = V2FrameBody.SessionHello(
                    protocolMinor = 0,
                    deviceId = "cli-p2-ping",
                    deviceName = "PingFlood",
                    deviceType = DeviceType.WINDOWS,
                    listenPort = 54011,
                    clientNonce = FerrashTls.generateCsprngHex256(),
                    minChunkBytes = ProtocolV2Constants.MIN_CHUNK_BYTES,
                    preferredChunkBytes = ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                    maxChunkBytes = ProtocolV2Constants.MAX_CHUNK_BYTES
                )
                FerrashProtocolV2.writeJsonFrame(output, MsgTypeV2.SESSION_HELLO, 0, 0L, 1L, hello)
                val ack = FerrashProtocolV2.readFrameInto(input, scratch, ProtocolV2Constants.DEFAULT_CHUNK_BYTES).body as V2FrameBody.SessionAck
                assertTrue(ack.accepted)
                assertEquals(1L, ack.inReplyTo)

                var sawError = false
                for (i in 0 until 20) {
                    val mid = (i + 2).toLong()
                    val pingFrame = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN).apply {
                        put(ProtocolV2Constants.WIRE_VERSION_V2)
                        put(0)
                        put(MsgTypeV2.PING.opcode.toByte())
                        put(0)
                        putInt(0)
                        putInt(mid.toInt())
                        putInt(4)
                        put("ping".toByteArray(Charsets.US_ASCII))
                    }.array()
                    output.write(pingFrame)
                    output.flush()
                    val resp = runCatching {
                        FerrashProtocolV2.readFrameInto(input, scratch, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
                    }.getOrNull()
                    if (resp == null || resp.body is V2FrameBody.Error) {
                        if (resp?.body is V2FrameBody.Error) {
                            assertEquals(FerrashErrorCode.MALFORMED_FRAME.code, (resp.body as V2FrameBody.Error).errorCode)
                        }
                        sawError = true
                        break
                    }
                }
                assertTrue("PING flood must be terminated", sawError)
            } finally {
                FerrashTls.closeGracefully(conn1.socket)
            }

            // 2. F15: Non-monotonic msg_id rejected
            val conn2 = FerrashTls.connectTls(
                host = "127.0.0.1",
                port = boundPort,
                connectTimeoutMs = 3_000,
                handshakeTimeoutMs = 5_000,
                expectedFingerprint = srvIdentity.fingerprintHex,
                clientIdentity = null,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V2)
            )
            try {
                val input = DataInputStream(BufferedInputStream(conn2.socket.inputStream, 64 * 1024))
                val output = BufferedOutputStream(conn2.socket.outputStream, 64 * 1024)
                val scratch = ByteArray(ProtocolV2Constants.MAX_CHUNK_BYTES)

                val hello = V2FrameBody.SessionHello(
                    protocolMinor = 0,
                    deviceId = "cli-p2-mono",
                    deviceName = "MonoTest",
                    deviceType = DeviceType.WINDOWS,
                    listenPort = 54012,
                    clientNonce = FerrashTls.generateCsprngHex256(),
                    minChunkBytes = ProtocolV2Constants.MIN_CHUNK_BYTES,
                    preferredChunkBytes = ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                    maxChunkBytes = ProtocolV2Constants.MAX_CHUNK_BYTES
                )
                FerrashProtocolV2.writeJsonFrame(output, MsgTypeV2.SESSION_HELLO, 0, 0L, 1L, hello)
                FerrashProtocolV2.readFrameInto(input, scratch, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)

                // Re-use msg_id = 1 (non-monotonic!)
                val badPing = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN).apply {
                    put(ProtocolV2Constants.WIRE_VERSION_V2)
                    put(0)
                    put(MsgTypeV2.PING.opcode.toByte())
                    put(0)
                    putInt(0)
                    putInt(1)
                    putInt(4)
                    put("bad!".toByteArray(Charsets.US_ASCII))
                }.array()
                output.write(badPing)
                output.flush()
                val errFrame = FerrashProtocolV2.readFrameInto(input, scratch, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
                assertTrue(errFrame.body is V2FrameBody.Error)
                assertEquals(FerrashErrorCode.MALFORMED_FRAME.code, (errFrame.body as V2FrameBody.Error).errorCode)
            } finally {
                FerrashTls.closeGracefully(conn2.socket)
            }
        } finally {
            server.stop()
            scope.cancel()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun f10_tamperedResumeRecordRejectedAndNeverDeletesVictimFile() {
        val storeDir = Files.createTempDirectory("ferrash-p2-f10-store").toFile()
        val outsideDir = Files.createTempDirectory("ferrash-p2-f10-outside").toFile()
        val victim = File(outsideDir, "important.txt").apply { writeText("KEEP ME") }

        try {
            val fp = "A".repeat(64)
            val manifest = "b".repeat(64)
            val token = "c".repeat(64)
            val now = ResumeStore.currentUnixSeconds()
            val tamperedJson = """
                {
                  "sessions": [{
                    "peer_fingerprint": "$fp",
                    "transfer_id": "tx-f10-evil",
                    "resume_token": "$token",
                    "manifest_sha256": "$manifest",
                    "conflict_resolution": "RENAME",
                    "created_at_unix": $now,
                    "expires_at_unix": ${now + 3600},
                    "files": [{
                      "file_index": 0,
                      "name": "photo.jpg",
                      "expected_size": 100,
                      "temp_part_path": "${victim.absolutePath.replace("\\", "\\\\")}",
                      "completed": false
                    }]
                  }]
                }
            """.trimIndent()
            File(storeDir, "resume_sessions.json").writeText(tamperedJson, Charsets.UTF_8)

            val store = ResumeStore(storeDir)
            val key = CompositeTransferKey(fp, "tx-f10-evil")
            assertFalse(store.validatePartPath(victim.absolutePath))
            assertNull("Tampered session pointing outside tempPartDir must be rejected on load", store.getSession(key))

            store.discardSession(key, deletePartFiles = true)
            store.invalidatePeer(fp)
            assertTrue("Victim file outside parts dir must NEVER be deleted", victim.exists())
            assertEquals("KEEP ME", victim.readText())
        } finally {
            storeDir.deleteRecursively()
            outsideDir.deleteRecursively()
        }
    }

    @Test
    fun f11_strictJsonRejectsDuplicateKeysTruncationSaturationAndCoercion() {
        // 1. Duplicate keys rejected (top-level & nested)
        val dupTop = """{"type":"transfer_complete","transfer_id":"tx-1","transfer_id":"tx-2"}"""
        assertThrowsProtocolOrV2 { FerrashProtocol.decodeFromJson(dupTop) }
        val dupNested = """{"a":{"k":1,"k":2}}"""
        var dupCaught = false
        try {
            StrictJson.parseObject(dupNested)
        } catch (_: JSONException) {
            dupCaught = true
        }
        assertTrue("Nested duplicate key must fail", dupCaught)

        // 2. file_index = 4294967296 (would wrap to 0 under org.json.getInt) MUST fail
        val wrapIdx = """{"transfer_id":"tx-1","file_index":4294967296,"start_offset":0,"size_bytes":10}"""
        assertThrowsProtocolOrV2 {
            FerrashProtocolV2.decodeBodyJson(MsgTypeV2.FILE_START, wrapIdx)
        }

        // 3. size_bytes > Long.MAX_VALUE (9223372036854775808) MUST fail instead of saturating
        val satLong = """{"transfer_id":"tx-1","file_index":0,"start_offset":0,"size_bytes":9223372036854775808}"""
        assertThrowsProtocolOrV2 {
            FerrashProtocolV2.decodeBodyJson(MsgTypeV2.FILE_START, satLong)
        }

        // 4. Stringified numbers, fractional numbers, and stringified booleans MUST fail
        val strNum = """{"transfer_id":"tx-1","file_index":"0","start_offset":0,"size_bytes":"100"}"""
        assertThrowsProtocolOrV2 {
            FerrashProtocolV2.decodeBodyJson(MsgTypeV2.FILE_START, strNum)
        }
        val floatNum = """{"transfer_id":"tx-1","file_index":0,"start_offset":0,"size_bytes":10.5}"""
        assertThrowsProtocolOrV2 {
            FerrashProtocolV2.decodeBodyJson(MsgTypeV2.FILE_START, floatNum)
        }
        val strBool = """{"type":"transfer_decision","transfer_id":"tx-1","accepted":"true"}"""
        assertThrowsProtocolOrV2 { FerrashProtocol.decodeFromJson(strBool) }
    }

    @Test
    fun f12_manifestSemanticsReservedNamesNbspCollisionsPathLenSurrogateAndUiRelPath(): Unit = runBlocking {
        // 1. Newly closed reserved names & NBSP variants rejected
        for (bad in listOf(
            "CONIN$", "CONOUT$", "conin$.txt", "COM0.txt", "LPT0",
            "report\u00A0.txt", "\u00A0lead.txt", "wide\u3000space.txt"
        )) {
            assertFalse("Expected '$bad' to be rejected", ProtocolConstants.isSafeFileName(bad))
        }

        // 2. Existing security battery preserved
        for (bad in listOf(
            "../escape.txt", "file.txt:ads", "CON", "NUL.txt", "COM1.log",
            "LPT9", "AUX", "PRN.doc", "trailing.", "trailing ", "x\u202Egpj.exe", "a\u200Bb.txt"
        )) {
            assertFalse("Regression: '$bad' must remain rejected", ProtocolConstants.isSafeFileName(bad))
        }

        // 3. Overly long relative path (~4,020 chars) rejected
        val seg = "a".repeat(190)
        val longRel = List(20) { seg }.joinToString("/")
        assertFalse(ProtocolConstants.isSafeRelativePath(longRel))

        // 4. Case-only, NFC/NFD, and file-vs-dir collisions rejected pre-approval
        assertNotNull(
            ProtocolConstants.validateManifestPathsAndCollisions(
                listOf("File.txt" to null, "file.txt" to null)
            )
        )
        assertNotNull(
            ProtocolConstants.validateManifestPathsAndCollisions(
                listOf("caf\u00E9.txt" to null, "cafe\u0301.txt" to null)
            )
        )
        assertNotNull(
            ProtocolConstants.validateManifestPathsAndCollisions(
                listOf<Pair<String, String?>>("docs" to "docs", "report.txt" to "docs/report.txt")
            )
        )

        // 5. Android sanitizer code-point truncation NEVER splits surrogate pairs
        val emojis = "\uD83D\uDE00".repeat(250) // 250 code points = 500 UTF-16 chars
        val sanitized = AndroidTransferStorage.sanitizeExternalFileName(emojis)
        assertTrue(sanitized.codePointCount(0, sanitized.length) <= ProtocolConstants.MAX_FILE_NAME_CHARS)
        var i = 0
        while (i < sanitized.length) {
            val c = sanitized[i]
            if (Character.isHighSurrogate(c)) {
                assertTrue("Unpaired high surrogate at $i", i + 1 < sanitized.length && Character.isLowSurrogate(sanitized[i + 1]))
                i += 2
            } else {
                assertFalse("Unpaired low surrogate at $i", Character.isLowSurrogate(c))
                i += 1
            }
        }

        // 6. Live v2 approval UI receives relative_path instead of flattened name
        val tempDir = Files.createTempDirectory("ferrash-p2-f12-ui").toFile()
        val srvIdentity = FerrashTls.generateIdentity("android-srv-f12")
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val boundPortDeferred = CompletableDeferred<Int>()
        val offerReceived = CompletableDeferred<TransferEvent.IncomingOffer>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("android-srv-f12", "AndroidF12", DeviceType.ANDROID, 53317, srvIdentity.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(tempDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                if (ev is ConnectionEvent.ListenerStarted && !boundPortDeferred.isCompleted) {
                    boundPortDeferred.complete(ev.port)
                }
            },
            onTransferEvent = { ev ->
                if (ev is TransferEvent.IncomingOffer) offerReceived.complete(ev)
            },
            policyProvider = { ReceivePolicy(receiveReady = true, autoAcceptEnabled = false) },
            limits = ConnectionLimits(),
            resumeStore = ResumeStore(File(tempDir, ".resume"))
        )
        server.start(srvIdentity, 0)
        val boundPort = withTimeout(5_000L) { boundPortDeferred.await() }
        try {
            val conn = FerrashTls.connectTls(
                host = "127.0.0.1",
                port = boundPort,
                connectTimeoutMs = 3_000,
                handshakeTimeoutMs = 5_000,
                expectedFingerprint = srvIdentity.fingerprintHex,
                clientIdentity = null,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V2)
            )
            try {
                val input = DataInputStream(BufferedInputStream(conn.socket.inputStream, 64 * 1024))
                val output = BufferedOutputStream(conn.socket.outputStream, 64 * 1024)
                val scratch = ByteArray(ProtocolV2Constants.MAX_CHUNK_BYTES)
                FerrashProtocolV2.writeJsonFrame(
                    output, MsgTypeV2.SESSION_HELLO, 0, 0L, 1L,
                    V2FrameBody.SessionHello(
                        0, "cli-f12", "CliF12", DeviceType.WINDOWS, 54013,
                        FerrashTls.generateCsprngHex256(),
                        ProtocolV2Constants.MIN_CHUNK_BYTES,
                        ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                        ProtocolV2Constants.MAX_CHUNK_BYTES
                    )
                )
                FerrashProtocolV2.readFrameInto(input, scratch, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
                val entries = listOf(FileEntryV2(0, "report.pdf", 64L, "Finance/2026/report.pdf"))
                FerrashProtocolV2.writeJsonFrame(
                    output, MsgTypeV2.TRANSFER_OFFER, 0, 1L, 2L,
                    V2FrameBody.TransferOffer(
                        "tx-f12-ui", 1, 64L, "sha256",
                        FerrashProtocolV2.computeManifestSha256(entries), 0, entries
                    )
                )
                val incoming = withTimeout(5_000L) { offerReceived.await() }
                assertEquals("Finance/2026/report.pdf", incoming.handle.request.files[0].name)
                incoming.handle.decision.complete(IncomingApproval(false, ConflictResolution.RENAME))
            } finally {
                FerrashTls.closeGracefully(conn.socket)
            }
        } finally {
            server.stop()
            scope.cancel()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun f13_and_f14_pairingParserNeverThrowsAndDeviceNameRejectsBidiZeroWidth() {
        val fp = "A".repeat(64)

        // F13: Name > 64 chars returns Result.failure (MUST NOT throw ProtocolException)
        val longNameUri = "ferrash://pair?v=1&id=dev-1&name=${"X".repeat(65)}&type=windows&fp=$fp&port=53317"
        val longRes = PairingPayload.parseUri(longNameUri)
        assertTrue("Name > 64 chars must return Result.failure, not throw", longRes.isFailure)

        // F13: Duplicate query parameter rejected
        val dupUri = "ferrash://pair?v=1&id=dev-1&name=PC&type=windows&fp=$fp&fp=${"B".repeat(64)}&port=53317"
        assertTrue(PairingPayload.parseUri(dupUri).isFailure)

        // F13: Oversized URI (> 1024 bytes) rejected
        val hugeUri = "ferrash://pair?v=1&id=dev-1&name=${"A".repeat(1100)}&type=windows&fp=$fp&port=53317"
        assertTrue(PairingPayload.parseUri(hugeUri).isFailure)

        // F13: Non-ASCII UTF-8 preserved (not truncated to low byte) & invalid UTF-8 percent escape rejected
        val unicodeUri = "ferrash://pair?v=1&id=dev-u&name=Café-日本語&type=android&fp=$fp&port=53317&ip=192.168.1.5"
        val parsedUnicode = PairingPayload.parseUri(unicodeUri).getOrThrow()
        assertEquals("Café-日本語", parsedUnicode.deviceName)
        val badUtf8Uri = "ferrash://pair?v=1&id=dev-u&name=%FF%FE&type=android&fp=$fp&port=53317"
        assertTrue(PairingPayload.parseUri(badUtf8Uri).isFailure)

        // F13: Pure syntactic IP literal validator (no DNS, rejects hostnames with ':')
        assertTrue(PairingPayload.isValidIpLiteral("192.168.1.10"))
        assertTrue(PairingPayload.isValidIpLiteral("fe80::1%wlan0"))
        assertTrue(PairingPayload.isValidIpLiteral("fd12:3456::1"))
        assertFalse(PairingPayload.isValidIpLiteral("evil.example.com:80"))
        assertFalse(PairingPayload.isValidIpLiteral("192.168.01.1"))

        // F14: Device names with BiDi RLO, ZWSP, BOM, or control chars rejected everywhere
        for (bad in listOf("safe\u202Etxt.exe", "a\u200Bb", "\uFEFFPhone", "bad\nname", "bad\u0000name")) {
            var rejected = false
            try {
                FerrashProtocol.sanitizeDeviceName(bad)
            } catch (_: ProtocolException) {
                rejected = true
            }
            assertTrue("Expected device name '$bad' to be rejected", rejected)
        }
        val rloUri = "ferrash://pair?v=1&id=dev-1&name=safe%E2%80%AEtxt.exe&type=windows&fp=$fp&port=53317"
        assertTrue(PairingPayload.parseUri(rloUri).isFailure)
        val zwspUri = "ferrash://pair?v=1&id=dev-1&name=a%E2%80%8Bb&type=windows&fp=$fp&port=53317"
        assertTrue(PairingPayload.parseUri(zwspUri).isFailure)
    }

    private fun assertThrowsProtocolOrV2(block: () -> Unit) {
        var caught = false
        try {
            block()
        } catch (_: ProtocolException) {
            caught = true
        } catch (_: FerrashProtocolV2Exception) {
            caught = true
        }
        assertTrue("Expected ProtocolException or FerrashProtocolV2Exception", caught)
    }
}
