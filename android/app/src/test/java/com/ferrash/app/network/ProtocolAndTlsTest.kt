package com.ferrash.app.network

import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.transfer.DirectoryTransferStorage
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap

class ProtocolAndTlsTest {

    @Test
    fun framingRoundtrip_supportsJsonAndBinaryChunk_andEnforcesSizeLimits() {
        val hello = ProtocolMessage.Hello(
            deviceId = "android-test-01",
            deviceName = "Pixel-Phone",
            deviceType = DeviceType.ANDROID,
            protocolVersion = ProtocolConstants.PROTOCOL_VERSION,
            listenPort = ProtocolConstants.DEFAULT_PORT,
            certFingerprint = "A".repeat(64)
        )
        val chunkPayload = ByteArray(4096) { (it * 13 and 0xFF).toByte() }

        val out = ByteArrayOutputStream()
        FerrashProtocol.writeJsonFrame(out, hello)
        FerrashProtocol.writeChunkFrame(out, chunkPayload, chunkPayload.size)

        val input = DataInputStream(ByteArrayInputStream(out.toByteArray()))
        val readBuf = ByteArray(ProtocolConstants.CHUNK_SIZE_BYTES)

        val frame1 = FerrashProtocol.readWireFrame(input, readBuf)
        assertTrue(frame1 is WireFrame.Json)
        assertEquals(hello, (frame1 as WireFrame.Json).message)

        val frame2 = FerrashProtocol.readWireFrame(input, readBuf)
        assertTrue(frame2 is WireFrame.Chunk)
        assertEquals(chunkPayload.size, (frame2 as WireFrame.Chunk).length)
        assertArrayEquals(chunkPayload, readBuf.copyOf(frame2.length))

        // Header yang mengklaim ukuran > MAX_CONTROL_MESSAGE_BYTES wajib ditolak
        val badHeader = byteArrayOf(
            ProtocolConstants.FRAME_TAG_JSON,
            0x00, 0x01, 0x00, 0x00 // 65536 > 16384
        )
        try {
            FerrashProtocol.readJsonFrame(DataInputStream(ByteArrayInputStream(badHeader)))
            fail("Oversized JSON frame should have failed")
        } catch (_: ProtocolException) {
            // expected
        }
    }

    @Test
    fun tls13Handshake_succeeds_andRejectsMismatchedTofuFingerprint() = runBlocking {
        val tempDir = Files.createTempDirectory("ferrash-tls-test").toFile()
        val serverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val serverTls = FerrashTls.generateIdentity("win-server-01")
        val boundPortDeferred = CompletableDeferred<Int>()

        val serverIdentity = LocalIdentity(
            deviceId = "win-server-01",
            deviceName = "Desktop-Windows",
            deviceType = DeviceType.WINDOWS,
            listenPort = 0,
            certFingerprint = serverTls.fingerprintHex,
            receiveReady = true
        )

        val server = FerrashTlsServer(
            scope = serverScope,
            identityProvider = { serverIdentity },
            storageProvider = { DirectoryTransferStorage(tempDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { event ->
                if (event is ConnectionEvent.ListenerStarted) {
                    boundPortDeferred.complete(event.port)
                }
            },
            onTransferEvent = {}
        )

        try {
            server.start(serverTls, 0)
            val port = boundPortDeferred.await()

            val clientTls = FerrashTls.generateIdentity("android-client-01")
            val clientIdentity = LocalIdentity(
                deviceId = "android-client-01",
                deviceName = "Pixel-Android",
                deviceType = DeviceType.ANDROID,
                listenPort = 53317,
                certFingerprint = clientTls.fingerprintHex,
                receiveReady = true
            )

            // 1. Handshake pertama berhasil dan menangkap SHA-256 fingerprint server
            val firstResult = FerrashConnection.connectAndHandshake(
                host = "127.0.0.1",
                port = port,
                local = clientIdentity,
                isManual = true,
                expectedFingerprint = null
            )
            assertTrue("Expected handshake success, got: ${firstResult.exceptionOrNull()}", firstResult.isSuccess)
            val device = firstResult.getOrThrow()
            assertEquals("win-server-01", device.id)
            assertEquals("Desktop-Windows", device.name)
            assertEquals(DeviceType.WINDOWS, device.deviceType)
            assertEquals(ConnectionStatus.CONNECTED, device.status)
            assertNotNull(device.certFingerprint)
            assertEquals(serverTls.fingerprintHex, device.certFingerprint)

            // 2. Pin fingerprint yang salah (simulasi MITM) wajib ditolak pada lapisan TLS!
            val mismatchResult = FerrashConnection.connectAndHandshake(
                host = "127.0.0.1",
                port = port,
                local = clientIdentity,
                isManual = true,
                expectedFingerprint = "0".repeat(64)
            )
            assertTrue("Mismatched TLS fingerprint must be rejected", mismatchResult.isFailure)
        } finally {
            server.stop()
            serverScope.cancel()
            tempDir.deleteRecursively()
        }
    }
}
