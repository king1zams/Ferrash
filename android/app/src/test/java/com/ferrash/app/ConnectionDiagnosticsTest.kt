package com.ferrash.app

import com.ferrash.app.domain.DeviceType
import com.ferrash.app.network.ConnectionDiagnostics
import com.ferrash.app.network.DiagnosticErrorCode
import com.ferrash.app.network.DiagnosticStage
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.settings.AppLanguage
import com.ferrash.app.transfer.DirectoryTransferStorage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap

class ConnectionDiagnosticsTest {

    private fun testIdentity(id: String, name: String, port: Int, ready: Boolean = true) = LocalIdentity(
        deviceId = id,
        deviceName = name,
        deviceType = DeviceType.ANDROID,
        listenPort = port,
        receiveReady = ready
    )

    private fun tempTlsIdentity(id: String) = FerrashTls.loadOrGenerateIdentity(
        id,
        File(System.getProperty("java.io.tmpdir"), "ferrash-diag-test-$id-${System.nanoTime()}.p12")
    )

    // 1. Device not discovered
    @Test
    fun diag01_deviceNotDiscovered() = runBlocking {
        val local = testIdentity("and-diag-01", "AndroidClient", 53317)
        val diag = ConnectionDiagnostics.runReadOnlyDiagnostics(
            rawCandidates = emptyList(),
            port = 53317,
            deviceIdHint = null,
            deviceNameHint = null,
            advertisedReady = null,
            expectedFingerprint = null,
            local = local,
            clientIdentity = null,
            lang = AppLanguage.ENGLISH
        )
        assertFalse(diag.isSuccess)
        assertEquals(DiagnosticStage.DISCOVERY, diag.stage)
        assertEquals(DiagnosticErrorCode.DISC_NOT_FOUND, diag.errorCode)
        assertFalse(diag.isRetryable)
    }

    // 2. Invalid destination address & unscoped IPv6 link-local
    @Test
    fun diag02_invalidDestinationAddressesAndUnscopedLinkLocal() {
        val (_, badPort) = ConnectionDiagnostics.parseAndOrderCandidates(listOf("192.168.1.10"), 80)
        assertEquals(DiagnosticErrorCode.ADDR_INVALID_ENDPOINT, badPort?.first)

        val (_, badV4) = ConnectionDiagnostics.parseAndOrderCandidates(listOf("999.1.2.3"), 53317)
        assertEquals(DiagnosticErrorCode.ADDR_IPV4_FAILED, badV4?.first)

        val (_, unscopedLl) = ConnectionDiagnostics.parseAndOrderCandidates(
            listOf("fe80::1a2b:3c4d:5e6f:7890"),
            53317
        )
        assertEquals(DiagnosticErrorCode.ADDR_IPV6_LINK_LOCAL_NO_SCOPE, unscopedLl?.first)

        // Ordering prefers LAN IPv4 over Tailscale CGNAT and Global IPv6
        val (ordered, err) = ConnectionDiagnostics.parseAndOrderCandidates(
            listOf("fe80::dead:beef", "100.96.157.85", "2404:c0:a607:bf26::1", "192.168.100.15"),
            53317
        )
        assertNull(err)
        assertEquals("192.168.100.15", ordered.first().raw)
    }

    // 3. Connection refused
    @Test
    fun diag03_connectionRefused() = runBlocking {
        val probe = ServerSocket(0)
        val closedPort = probe.localPort
        probe.close()

        val local = testIdentity("and-diag-03", "AndroidClient", 53317)
        val (res, diag) = ConnectionDiagnostics.connectAndHandshakeWithDiagnostics(
            rawCandidates = listOf("127.0.0.1"),
            port = closedPort,
            local = local,
            isManual = true,
            deviceIdHint = "closed-peer",
            deviceNameHint = "ClosedPeer",
            expectedFingerprint = null,
            clientIdentity = null,
            lang = AppLanguage.ENGLISH
        )
        assertTrue(res.isFailure)
        assertEquals(DiagnosticStage.TCP_CONNECTION, diag.stage)
        assertEquals(DiagnosticErrorCode.TCP_REFUSED, diag.errorCode)
        assertTrue(diag.isRetryable)
    }

    // 4. Connection timeout & 5. Network unreachable
    @Test
    fun diag04And05_timeoutAndNetworkUnreachableClassification() {
        assertEquals(
            DiagnosticErrorCode.TCP_TIMEOUT,
            ConnectionDiagnostics.classifyTcpException(SocketTimeoutException("connect timed out"))
        )
        assertEquals(
            DiagnosticErrorCode.TCP_NET_UNREACHABLE,
            ConnectionDiagnostics.classifyTcpException(ConnectException("ENETUNREACH (Network is unreachable)"))
        )
        assertEquals(
            DiagnosticErrorCode.TCP_HOST_UNREACHABLE,
            ConnectionDiagnostics.classifyTcpException(NoRouteToHostException("No route to host"))
        )
        assertEquals(
            DiagnosticErrorCode.TCP_PERMISSION_DENIED,
            ConnectionDiagnostics.classifyTcpException(SecurityException("EACCES permission denied"))
        )
    }

    // 6. TLS handshake failure MUST NOT be classified as TCP
    @Test
    fun diag06_tlsHandshakeFailureNotMisclassifiedAsTcp() = runBlocking {
        val plainServer = ServerSocket(0)
        val port = plainServer.localPort
        val serverThread = Thread {
            runCatching {
                plainServer.accept().use { sock ->
                    sock.getOutputStream().write("NOT_TLS_PLAIN_TEXT\r\n".toByteArray())
                    sock.getOutputStream().flush()
                }
            }
        }
        serverThread.start()

        val local = testIdentity("and-diag-06", "AndroidClient", 53317)
        val (res, diag) = ConnectionDiagnostics.connectAndHandshakeWithDiagnostics(
            rawCandidates = listOf("127.0.0.1"),
            port = port,
            local = local,
            isManual = true,
            deviceIdHint = null,
            deviceNameHint = "PlainPeer",
            expectedFingerprint = null,
            clientIdentity = null,
            lang = AppLanguage.ENGLISH
        )
        runCatching { plainServer.close() }
        serverThread.join(1_000)

        assertTrue(res.isFailure)
        assertEquals(DiagnosticStage.TLS_HANDSHAKE, diag.stage)
        assertNotEquals(DiagnosticStage.TCP_CONNECTION, diag.stage)
    }

    // 7. Fingerprint mismatch, 10. IPv4 fallback, & 11. Successful connection + read-only diagnostics
    @Test
    fun diag07_10_11_fingerprintMismatchIpv4FallbackAndSuccess() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val serverTls = tempTlsIdentity("and-srv-10")
        val startedPort = java.util.concurrent.CompletableFuture<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { testIdentity("and-srv-10", "AndroidServer10", startedPort.getNow(0), true) },
            storageProvider = { DirectoryTransferStorage(File(System.getProperty("java.io.tmpdir"), "ferrash-diag-store")) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { ev ->
                if (ev is com.ferrash.app.network.ConnectionEvent.ListenerStarted) {
                    startedPort.complete(ev.port)
                }
            },
            onTransferEvent = {}
        )
        server.start(serverTls, 0)
        val boundPort = startedPort.get(5, java.util.concurrent.TimeUnit.SECONDS)

        try {
            val clientLocal = testIdentity("and-cli-10", "AndroidClient10", 53318)

            // 7. Fingerprint mismatch -> TLS_FINGERPRINT_MISMATCH, NOT retryable
            val (mismatchRes, mismatchDiag) = ConnectionDiagnostics.connectAndHandshakeWithDiagnostics(
                rawCandidates = listOf("127.0.0.1"),
                port = boundPort,
                local = clientLocal,
                isManual = true,
                deviceIdHint = "and-srv-10",
                deviceNameHint = "AndroidServer10",
                expectedFingerprint = "0".repeat(64),
                clientIdentity = null,
                lang = AppLanguage.ENGLISH
            )
            assertTrue(mismatchRes.isFailure)
            assertEquals(DiagnosticStage.TLS_HANDSHAKE, mismatchDiag.stage)
            assertEquals(DiagnosticErrorCode.TLS_FINGERPRINT_MISMATCH, mismatchDiag.errorCode)
            assertFalse(mismatchDiag.isRetryable)
            assertNull(mismatchDiag.errorCode.autoRetryBackoffMs)

            // 10 & 11. IPv4 fallback after unscoped IPv6 + valid pinned fingerprint -> READY
            val (okRes, okDiag) = ConnectionDiagnostics.connectAndHandshakeWithDiagnostics(
                rawCandidates = listOf("fe80::dead:beef", "127.0.0.1"),
                port = boundPort,
                local = clientLocal,
                isManual = true,
                deviceIdHint = "and-srv-10",
                deviceNameHint = "AndroidServer10",
                expectedFingerprint = serverTls.fingerprintHex,
                clientIdentity = null,
                lang = AppLanguage.ENGLISH
            )
            assertTrue(okRes.isSuccess)
            assertTrue(okDiag.isSuccess)
            assertEquals(DiagnosticStage.READY, okDiag.stage)
            assertEquals(DiagnosticErrorCode.OK, okDiag.errorCode)
            assertEquals("127.0.0.1", okRes.getOrNull()?.ipAddress)

            // Read-only diagnostics with ready=false -> TX_RECEIVER_NOT_READY
            val pausedDiag = ConnectionDiagnostics.runReadOnlyDiagnostics(
                rawCandidates = listOf("127.0.0.1"),
                port = boundPort,
                deviceIdHint = "and-srv-10",
                deviceNameHint = "AndroidServer10",
                advertisedReady = false,
                expectedFingerprint = serverTls.fingerprintHex,
                local = clientLocal,
                clientIdentity = null,
                lang = AppLanguage.INDONESIAN
            )
            assertEquals(DiagnosticErrorCode.TX_RECEIVER_NOT_READY, pausedDiag.errorCode)
            assertEquals(DiagnosticStage.TRANSFER_INITIALIZATION, pausedDiag.stage)
        } finally {
            server.stop()
            scope.cancel()
        }
    }

    // 8. Invalid handshake & 9. Receiver not ready & 12. Retryable vs non-retryable
    @Test
    fun diag08_09_12_handshakeReceiverNotReadyAndRetryPolicy() {
        assertEquals(
            DiagnosticErrorCode.HS_INVALID_PROTOCOL_VERSION,
            ConnectionDiagnostics.fromFerrashErrorCode(FerrashErrorCode.UNSUPPORTED_VERSION)
        )
        assertEquals(
            DiagnosticErrorCode.HS_INVALID_MESSAGE,
            ConnectionDiagnostics.fromFerrashErrorCode(FerrashErrorCode.MALFORMED_FRAME)
        )
        assertEquals(
            DiagnosticErrorCode.TX_RECEIVER_NOT_READY,
            ConnectionDiagnostics.fromFerrashErrorCode(FerrashErrorCode.RECEIVER_UNAVAILABLE)
        )
        assertEquals(
            DiagnosticErrorCode.TX_REJECTED,
            ConnectionDiagnostics.fromFerrashErrorCode(FerrashErrorCode.RECEIVER_REJECTED)
        )

        // Retryable transport errors
        assertTrue(DiagnosticErrorCode.TCP_TIMEOUT.isRetryable)
        assertNotNull(DiagnosticErrorCode.TCP_TIMEOUT.autoRetryBackoffMs)
        assertTrue(DiagnosticErrorCode.TCP_REFUSED.isRetryable)
        assertNotNull(DiagnosticErrorCode.TCP_REFUSED.autoRetryBackoffMs)

        // Non-retryable security, version, address, and rejection errors
        val nonRetryable = listOf(
            DiagnosticErrorCode.TLS_FINGERPRINT_MISMATCH,
            DiagnosticErrorCode.TLS_CERT_VALIDATION_FAILED,
            DiagnosticErrorCode.HS_INVALID_PROTOCOL_VERSION,
            DiagnosticErrorCode.HS_AUTH_OR_TRUST_FAILED,
            DiagnosticErrorCode.TX_REJECTED,
            DiagnosticErrorCode.TX_RECEIVER_NOT_READY,
            DiagnosticErrorCode.ADDR_INVALID_ENDPOINT,
            DiagnosticErrorCode.ADDR_IPV6_LINK_LOCAL_NO_SCOPE
        )
        for (code in nonRetryable) {
            assertFalse("${code.code} must not be retryable", code.isRetryable)
            assertNull("${code.code} must never auto-retry", code.autoRetryBackoffMs)
        }
    }
}
