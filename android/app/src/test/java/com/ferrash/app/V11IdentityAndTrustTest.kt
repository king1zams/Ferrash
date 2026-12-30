package com.ferrash.app

import com.ferrash.app.data.FerrashPreferences
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashConnection
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.IdentityStorageException
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.PairingPayload
import com.ferrash.app.network.ProtocolMessage
import com.ferrash.app.network.QrCodeEncoder
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.settings.TrustCheckResult
import com.ferrash.app.settings.TrustedDevice
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.IncomingApproval
import com.ferrash.app.transfer.LocalFileSource
import com.ferrash.app.transfer.SendTransferRequest
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.TransferSender
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.BufferedOutputStream
import java.io.File
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap

class V11IdentityAndTrustTest {

    @Test
    fun identityPersistsAcrossRestartsAndRefusesSilentOverwriteWhenCorrupted() {
        val dir = Files.createTempDirectory("ferrash-v11-id").toFile()
        try {
            val ksFile = File(dir, "ferrash_identity.p12")

            // 1. First launch generates once and persists
            val first = FerrashTls.loadOrGenerateIdentity("android-persist-1", ksFile)
            assertEquals(64, first.fingerprintHex.length)
            assertTrue(ksFile.exists())

            // 2. Restart reloads the exact same identity & fingerprint
            val second = FerrashTls.loadOrGenerateIdentity("android-persist-1", ksFile)
            assertEquals(first.fingerprintHex, second.fingerprintHex)
            assertArrayEquals(first.certificate.encoded, second.certificate.encoded)

            // 3. Corrupted keystore must throw Corrupted and NEVER silently overwrite file
            val corruptBytes = "CORRUPTED-PKCS12-DO-NOT-OVERWRITE".toByteArray()
            ksFile.writeBytes(corruptBytes)
            try {
                FerrashTls.loadOrGenerateIdentity("android-persist-1", ksFile)
                fail("Expected IdentityStorageException.Corrupted on corrupted keystore")
            } catch (_: IdentityStorageException.Corrupted) {
                // Expected
            }
            assertArrayEquals(
                "Corrupted identity keystore must remain intact on disk",
                corruptBytes,
                ksFile.readBytes()
            )

            // 4. Explicit reset backs up old file and generates fresh identity
            val recovered = FerrashTls.resetAndRegenerateIdentity("android-persist-1", ksFile)
            assertEquals(64, recovered.fingerprintHex.length)
            assertTrue(File(dir, "ferrash_identity.p12.bak").exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun firstTimePairingQrPayloadAndLivePinnedTlsHandshake() = runBlocking {
        val dir = Files.createTempDirectory("ferrash-v11-qr").toFile()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val serverIdentity = FerrashTls.loadOrGenerateIdentity("win-host-qr", File(dir, "srv.p12"))
        val clientIdentity = FerrashTls.loadOrGenerateIdentity("android-qr", File(dir, "cli.p12"))
        val startedPort = CompletableDeferred<Int>()

        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity(
                    deviceId = "win-host-qr",
                    deviceName = "Office-PC",
                    deviceType = DeviceType.WINDOWS,
                    listenPort = startedPort.getCompleted(),
                    certFingerprint = serverIdentity.fingerprintHex
                )
            },
            storageProvider = { DirectoryTransferStorage(File(dir, "recv")) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                if (ev is ConnectionEvent.ListenerStarted) startedPort.complete(ev.port)
            },
            onTransferEvent = {}
        )

        try {
            server.start(serverIdentity, 0)
            val port = withTimeout(5_000) { startedPort.await() }

            val payload = PairingPayload(
                deviceId = "win-host-qr",
                deviceName = "Office-PC",
                deviceType = DeviceType.WINDOWS,
                certFingerprint = serverIdentity.fingerprintHex,
                ip = "127.0.0.1",
                port = port
            )
            val uri = payload.toUri()
            val parsed = PairingPayload.parseUri(uri).getOrThrow()
            assertEquals(payload, parsed)

            val qr = QrCodeEncoder.encode(uri)
            assertNotNull("QR matrix must encode pairing URI", qr)
            assertTrue(qr!!.size >= 29)
            assertTrue(qr.get(0, 0))

            val verified = FerrashConnection.connectAndHandshake(
                host = parsed.ip!!,
                port = parsed.port,
                local = LocalIdentity(
                    deviceId = "android-qr",
                    deviceName = "Pixel-Phone",
                    deviceType = DeviceType.ANDROID,
                    certFingerprint = clientIdentity.fingerprintHex
                ),
                isManual = true,
                expectedFingerprint = parsed.certFingerprint,
                clientIdentity = clientIdentity
            ).getOrThrow()

            assertEquals("win-host-qr", verified.id)
            assertEquals(serverIdentity.fingerprintHex, verified.certFingerprint)
        } finally {
            server.stop()
            scope.cancel()
            dir.deleteRecursively()
        }
    }

    @Test
    fun reconnectionAndNewTransferAfterRestartEnforcesPinnedFingerprint() = runBlocking {
        val dir = Files.createTempDirectory("ferrash-v11-restart").toFile()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val srvKs = File(dir, "srv.p12")
        val cliKs = File(dir, "cli.p12")
        val recvDir = File(dir, "recv").apply { mkdirs() }

        // Session 1: initial trust persisted
        val srvId1 = FerrashTls.loadOrGenerateIdentity("win-peer-1", srvKs)
        val cliId1 = FerrashTls.loadOrGenerateIdentity("android-peer-1", cliKs)
        val persistedJson = FerrashPreferences.encodeTrustedDevices(
            listOf(
                TrustedDevice(
                    deviceId = "win-peer-1",
                    deviceName = "Desktop-PC",
                    deviceType = DeviceType.WINDOWS,
                    certFingerprint = srvId1.fingerprintHex
                )
            )
        )

        // Simulate restart: reload keystores + trusted store
        val srvId2 = FerrashTls.loadOrGenerateIdentity("win-peer-1", srvKs)
        val cliId2 = FerrashTls.loadOrGenerateIdentity("android-peer-1", cliKs)
        val reloadedTrusted = FerrashPreferences.decodeTrustedDevices(persistedJson)
        val pinnedFp = TrustedDevice.pinnedFingerprintFor(reloadedTrusted, "win-peer-1")
        assertEquals(srvId2.fingerprintHex, pinnedFp)

        val startedPort = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity(
                    deviceId = "win-peer-1",
                    deviceName = "Desktop-PC",
                    deviceType = DeviceType.WINDOWS,
                    listenPort = startedPort.getCompleted(),
                    certFingerprint = srvId2.fingerprintHex
                )
            },
            storageProvider = { DirectoryTransferStorage(recvDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                if (ev is ConnectionEvent.ListenerStarted) startedPort.complete(ev.port)
            },
            onTransferEvent = { ev ->
                if (ev is TransferEvent.IncomingOffer) {
                    assertEquals(cliId2.fingerprintHex, ev.handle.request.authenticatedFingerprint)
                    ev.handle.decision.complete(
                        IncomingApproval(accepted = true, conflictResolution = ConflictResolution.RENAME)
                    )
                }
            }
        )

        try {
            server.start(srvId2, 0)
            val port = withTimeout(5_000) { startedPort.await() }

            // 1. Reconnect handshake with persisted pin
            val peer = FerrashConnection.connectAndHandshake(
                host = "127.0.0.1",
                port = port,
                local = LocalIdentity(
                    deviceId = "android-peer-1",
                    deviceName = "Pixel-Phone",
                    certFingerprint = cliId2.fingerprintHex
                ),
                isManual = false,
                expectedFingerprint = pinnedFp,
                clientIdentity = cliId2
            ).getOrThrow()
            assertEquals("win-peer-1", peer.id)

            // 2. New transfer TLS connection also verifies pinned fingerprint
            val srcFile = File(dir, "v11-doc.txt").apply { writeText("verified after restart") }
            var completed = false
            TransferSender.runSendTransfer(
                req = SendTransferRequest(
                    transferId = "tx-v11-restart",
                    targetHost = "127.0.0.1",
                    targetPort = port,
                    targetName = "Desktop-PC",
                    expectedFingerprint = pinnedFp,
                    files = listOf(LocalFileSource(srcFile)),
                    local = LocalIdentity(
                        deviceId = "android-peer-1",
                        deviceName = "Pixel-Phone",
                        certFingerprint = cliId1.fingerprintHex
                    ),
                    clientIdentity = cliId2
                ),
                cancelHandle = TransferCancelHandle(),
                onEvent = { ev -> if (ev is TransferEvent.Completed) completed = true }
            )

            assertTrue("Transfer after restart must complete", completed)
            assertEquals("verified after restart", File(recvDir, "v11-doc.txt").readText())
        } finally {
            server.stop()
            scope.cancel()
            dir.deleteRecursively()
        }
    }

    @Test
    fun fingerprintMismatchRejectedOnHandshakeAndNewTransfer() = runBlocking {
        val dir = Files.createTempDirectory("ferrash-v11-mismatch").toFile()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val legitServer = FerrashTls.generateIdentity("target-win")
        val impostorServer = FerrashTls.generateIdentity("target-win")
        assertNotEquals(legitServer.fingerprintHex, impostorServer.fingerprintHex)

        val startedPort = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity(
                    deviceId = "target-win",
                    deviceName = "Impostor-PC",
                    deviceType = DeviceType.WINDOWS,
                    listenPort = startedPort.getCompleted(),
                    certFingerprint = impostorServer.fingerprintHex
                )
            },
            storageProvider = { DirectoryTransferStorage(File(dir, "recv")) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                if (ev is ConnectionEvent.ListenerStarted) startedPort.complete(ev.port)
            },
            onTransferEvent = {}
        )

        try {
            server.start(impostorServer, 0)
            val port = withTimeout(5_000) { startedPort.await() }
            val client = FerrashTls.generateIdentity("android-sender")

            // 1. Handshake MUST reject mismatched certificate
            val hs = FerrashConnection.connectAndHandshake(
                host = "127.0.0.1",
                port = port,
                local = LocalIdentity("android-sender", "Phone", certFingerprint = client.fingerprintHex),
                isManual = false,
                expectedFingerprint = legitServer.fingerprintHex,
                clientIdentity = client
            )
            assertTrue("Handshake to mismatched cert must fail", hs.isFailure)

            // 2. New transfer TLS connection MUST also reject mismatched certificate
            val src = File(dir, "private.txt").apply { writeText("must not transmit") }
            var failed = false
            TransferSender.runSendTransfer(
                req = SendTransferRequest(
                    transferId = "tx-mismatch",
                    targetHost = "127.0.0.1",
                    targetPort = port,
                    targetName = "Target-PC",
                    expectedFingerprint = legitServer.fingerprintHex,
                    files = listOf(LocalFileSource(src)),
                    local = LocalIdentity("android-sender", "Phone", certFingerprint = client.fingerprintHex),
                    clientIdentity = client
                ),
                cancelHandle = TransferCancelHandle(),
                onEvent = { ev -> if (ev is TransferEvent.Failed) failed = true }
            )
            assertTrue("Transfer to mismatched cert must fail", failed)
        } finally {
            server.stop()
            scope.cancel()
            dir.deleteRecursively()
        }
    }

    @Test
    fun trustRevocationBlocksTrustedTransferAndDetectsMismatch() {
        val legitFp = "A".repeat(64)
        val spoofFp = "B".repeat(64)
        val initial = listOf(
            TrustedDevice("win-1", "Office-PC", DeviceType.WINDOWS, legitFp)
        )

        assertEquals(TrustCheckResult.TRUSTED, TrustedDevice.verifyIdentity(initial, "win-1", legitFp))
        assertEquals(TrustCheckResult.FINGERPRINT_MISMATCH, TrustedDevice.verifyIdentity(initial, "win-1", spoofFp))
        assertEquals(TrustCheckResult.FINGERPRINT_MISMATCH, TrustedDevice.verifyIdentity(initial, "win-1", null))

        // Revoke trust
        val afterRevoke = initial.filterNot { it.deviceId == "win-1" }
        val persisted = FerrashPreferences.decodeTrustedDevices(FerrashPreferences.encodeTrustedDevices(afterRevoke))
        assertEquals(TrustCheckResult.UNTRUSTED, TrustedDevice.verifyIdentity(persisted, "win-1", legitFp))
        assertNull(TrustedDevice.pinnedFingerprintFor(persisted, "win-1"))
    }

    @Test
    fun incomingHelloWithoutClientCertNeverTrustsSpoofedJsonFingerprint() = runBlocking {
        val dir = Files.createTempDirectory("ferrash-v11-nospoof").toFile()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val srvId = FerrashTls.generateIdentity("android-srv")
        val startedPort = CompletableDeferred<Int>()
        val incomingPeer = CompletableDeferred<com.ferrash.app.domain.Device>()

        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("android-srv", "My-Phone", certFingerprint = srvId.fingerprintHex)
            },
            storageProvider = { DirectoryTransferStorage(dir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                when (ev) {
                    is ConnectionEvent.ListenerStarted -> startedPort.complete(ev.port)
                    is ConnectionEvent.IncomingPeerVerified -> incomingPeer.complete(ev.device)
                    else -> {}
                }
            },
            onTransferEvent = {}
        )

        try {
            server.start(srvId, 0)
            val port = withTimeout(5_000) { startedPort.await() }

            // Connect WITHOUT client cert and advertise spoofed JSON fingerprint
            val conn = FerrashTls.connectTls(
                host = "127.0.0.1",
                port = port,
                connectTimeoutMs = 4_000,
                handshakeTimeoutMs = 4_000,
                expectedFingerprint = null,
                clientIdentity = null
            )
            conn.socket.use { sock ->
                val out = BufferedOutputStream(sock.outputStream)
                FerrashProtocol.writeJsonFrame(
                    out,
                    ProtocolMessage.Hello(
                        deviceId = "spoof-sender",
                        deviceName = "Spoofer",
                        deviceType = DeviceType.WINDOWS,
                        protocolVersion = ProtocolConstants.PROTOCOL_VERSION,
                        listenPort = 53317,
                        certFingerprint = "C".repeat(64)
                    )
                )
            }

            val peer = withTimeout(4_000) { incomingPeer.await() }
            assertNull(
                "Unauthenticated JSON cert_fingerprint must never populate verified certFingerprint",
                peer.certFingerprint
            )
        } finally {
            server.stop()
            scope.cancel()
            dir.deleteRecursively()
        }
    }

    @Test
    fun windowsAndroidCrossPlatformPairingAndFormatCompatibility() {
        val fp = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
        // Exact URI format emitted by Windows src/network/pairing.rs
        val windowsUri =
            "ferrash://pair?v=1&id=win-office-01&name=Work%20Laptop&type=windows&fp=$fp&port=53317&ip=192.168.1.10"

        val parsed = PairingPayload.parseUri(windowsUri).getOrThrow()
        assertEquals("win-office-01", parsed.deviceId)
        assertEquals("Work Laptop", parsed.deviceName)
        assertEquals(DeviceType.WINDOWS, parsed.deviceType)
        assertEquals(fp, parsed.certFingerprint)
        assertEquals(53317, parsed.port)
        assertEquals("192.168.1.10", parsed.ip)
        assertEquals(windowsUri, parsed.toUri())

        assertEquals("0123-4567", ProtocolConstants.formatShortFingerprint(fp))
        assertEquals(
            "0123 4567 89AB CDEF 0123 4567 89AB CDEF\n0123 4567 89AB CDEF 0123 4567 89AB CDEF",
            ProtocolConstants.formatFullFingerprint(fp)
        )
        assertFalse(PairingPayload.parseUri("ferrash://pair?v=1&id=bad&fp=short&port=53317").isSuccess)
    }
}
