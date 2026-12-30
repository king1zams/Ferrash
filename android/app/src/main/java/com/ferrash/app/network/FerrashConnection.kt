package com.ferrash.app.network

import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.Device
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.transfer.CompositeCancelRegistry
import com.ferrash.app.transfer.CompositeTransferKey
import com.ferrash.app.transfer.ConnectionLimits
import com.ferrash.app.transfer.IncomingOfferPayload
import com.ferrash.app.transfer.ReceivePolicy
import com.ferrash.app.transfer.ResumeStore
import com.ferrash.app.transfer.TransferDestinationStorage
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.TransferReceiver
import com.ferrash.app.transfer.V2ServerContext
import com.ferrash.app.transfer.V2TransferEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.File
import java.net.SocketException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/** Identitas perangkat lokal Android untuk handshake dan penerimaan file. */
data class LocalIdentity(
    val deviceId: String,
    val deviceName: String,
    val deviceType: DeviceType = DeviceType.ANDROID,
    val listenPort: Int = ProtocolConstants.DEFAULT_PORT,
    val certFingerprint: String = "",
    val receiveReady: Boolean = true
)

/** Token pembatalan transfer aktif (menutup socket segera agar blocking I/O berhenti instan). */
class TransferCancelHandle {
    val cancelled = AtomicBoolean(false)
    val pauseRequested = AtomicBoolean(false)
    @Volatile
    private var activeSocket: SSLSocket? = null

    fun attachSocket(socket: SSLSocket) {
        activeSocket = socket
        if (cancelled.get()) {
            runCatching { socket.close() }
        }
    }

    /** Signals a clean pause so v2 sender sends TRANSFER_CANCEL(keepPartialForResume = true) before closing. */
    fun requestPause() {
        pauseRequested.set(true)
    }

    fun cancel() {
        cancelled.set(true)
        runCatching { activeSocket?.close() }
    }
}

/** Event dari TCP/TLS listener dan handshake. */
sealed class ConnectionEvent {
    data class ListenerStarted(val port: Int) : ConnectionEvent()
    data class ListenerFailed(val port: Int, val error: String) : ConnectionEvent()
    data class IncomingPeerVerified(val device: Device) : ConnectionEvent()
}

object FerrashConnection {
    const val CONNECT_TIMEOUT_MS = 4_000
    const val HANDSHAKE_TIMEOUT_MS = 4_000

    /**
     * Membuka koneksi TCP + TLS 1.3 dengan ALPN `["ferrash/2", "ferrash/1"]` dan melakukan
     * handshake v2 (`SESSION_HELLO -> SESSION_ACK`) atau fallback otomatis ke v1 (`Hello -> HelloAck`).
     */
    suspend fun connectAndHandshake(
        host: String,
        port: Int,
        local: LocalIdentity,
        isManual: Boolean,
        expectedFingerprint: String? = null,
        clientIdentity: TlsIdentity? = null
    ): Result<Device> = V2TransferEngine.connectAndHandshakeV2OrV1(
        host = host,
        port = port,
        local = local,
        isManual = isManual,
        expectedFingerprint = expectedFingerprint,
        clientIdentity = clientIdentity
    )
}

/**
 * Dual-Protocol TLS 1.3 Server Listener pada port tunggal Ferrash (default 53317).
 * - Membatasi koneksi TCP global (16), per-IP (4), handshake TLS (8), pending approvals (8), & transfer aktif (V1-05).
 * - Melakukan ALPN dispatch deterministik: `"ferrash/2"` -> [V2TransferEngine]; legacy/empty -> v1 handler.
 * - Menggunakan composite cancellation key `(peerFp, transferId)` untuk mencegah kolisi V1-04.
 */
class FerrashTlsServer(
    private val scope: CoroutineScope,
    private val identityProvider: () -> LocalIdentity,
    private val storageProvider: () -> TransferDestinationStorage,
    private val cancelRegistry: ConcurrentHashMap<String, TransferCancelHandle>,
    private val onConnectionEvent: (ConnectionEvent) -> Unit,
    private val onTransferEvent: (TransferEvent) -> Unit,
    private val policyProvider: (() -> ReceivePolicy)? = null,
    private val limits: ConnectionLimits = ConnectionLimits(),
    private val compositeCancelRegistry: CompositeCancelRegistry = CompositeCancelRegistry(),
    private val resumeStore: ResumeStore = ResumeStore(File(System.getProperty("java.io.tmpdir"), "ferrash_resume_default")),
    private val onAutoAccepted: (senderName: String, summaryName: String) -> Unit = { _, _ -> },
    private val onFingerprintMismatch: (senderName: String) -> Unit = {}
) {
    @Volatile
    private var serverSocket: SSLServerSocket? = null
    private var acceptJob: Job? = null

    fun start(tlsIdentity: TlsIdentity, port: Int) {
        stop()
        acceptJob = scope.launch(Dispatchers.IO) {
            val server = try {
                FerrashTls.createServerSocket(tlsIdentity, port)
            } catch (e: Exception) {
                FerrashDiagLog.log(
                    "Listener",
                    "listener_bind_failed",
                    "port" to port.toString(),
                    "err" to (e.message ?: "bind_failed")
                )
                onConnectionEvent(
                    ConnectionEvent.ListenerFailed(
                        port = port,
                        error = "Gagal membuka port $port: ${e.message}"
                    )
                )
                return@launch
            }

            serverSocket = server
            val boundPort = server.localPort
            FerrashDiagLog.log(
                "Listener",
                "listener_started",
                "bind_addr" to (server.inetAddress?.hostAddress ?: "*"),
                "port" to boundPort.toString()
            )
            onConnectionEvent(ConnectionEvent.ListenerStarted(boundPort))

            try {
                while (isActive && !server.isClosed) {
                    val clientSocket = try {
                        server.accept() as SSLSocket
                    } catch (_: SocketException) {
                        break
                    } catch (_: Exception) {
                        continue
                    }

                    val peerIp = clientSocket.inetAddress?.hostAddress ?: "unknown"
                    val tcpPermit = limits.tryAcquireTcp(peerIp)
                    if (tcpPermit == null) {
                        FerrashDiagLog.log("listener", "tcp_limit_rejected", "peer_ip" to peerIp)
                        runCatching { clientSocket.close() }
                        continue
                    }

                    launch(Dispatchers.IO) {
                        tcpPermit.use {
                            handleIncomingClient(clientSocket, peerIp)
                        }
                    }
                }
            } finally {
                runCatching { server.close() }
            }
        }
    }

    fun stop() {
        runCatching { serverSocket?.close() }
        serverSocket = null
        acceptJob?.cancel()
        acceptJob = null
    }

    private suspend fun handleIncomingClient(tlsSocket: SSLSocket, peerIp: String) {
        try {
            val handshakePermit = limits.tryAcquireHandshake()
            if (handshakePermit == null) {
                FerrashDiagLog.log("listener", "handshake_limit_rejected", "peer_ip" to peerIp)
                runCatching { tlsSocket.close() }
                return
            }

            val negotiatedAlpn: String
            val authenticatedPeerFp: String?
            handshakePermit.use {
                FerrashDiagLog.log("Listener", "incoming_tcp_accepted", "peer_ip" to peerIp)
                tlsSocket.tcpNoDelay = true
                tlsSocket.soTimeout = FerrashConnection.HANDSHAKE_TIMEOUT_MS
                FerrashTls.configureServerSocketAlpn(tlsSocket)
                tlsSocket.startHandshake()
                negotiatedAlpn = runCatching { tlsSocket.applicationProtocol.orEmpty() }.getOrDefault("")
                authenticatedPeerFp = FerrashTls.extractAuthenticatedPeerFingerprint(tlsSocket)
                FerrashDiagLog.log(
                    "Listener",
                    "tls_handshake_ok",
                    "peer_ip" to peerIp,
                    "alpn" to negotiatedAlpn.ifEmpty { "v1" }
                )
            }

            // Deterministic ALPN dispatch: "ferrash/2" -> Protocol v2; otherwise legacy Protocol v1
            if (negotiatedAlpn == ProtocolV2Constants.ALPN_V2) {
                val effectivePolicyProvider = policyProvider ?: {
                    ReceivePolicy(receiveReady = identityProvider().receiveReady)
                }
                val v2Ctx = V2ServerContext(
                    identityProvider = identityProvider,
                    policyProvider = effectivePolicyProvider,
                    storageProvider = storageProvider,
                    limits = limits,
                    cancelRegistry = compositeCancelRegistry,
                    resumeStore = resumeStore,
                    onConnectionEvent = onConnectionEvent,
                    onTransferEvent = onTransferEvent,
                    onAutoAccepted = onAutoAccepted,
                    onFingerprintMismatch = onFingerprintMismatch
                )
                V2TransferEngine.handleIncomingV2Stream(
                    socket = tlsSocket,
                    peerIp = peerIp,
                    authenticatedPeerFp = authenticatedPeerFp,
                    ctx = v2Ctx
                )
                return
            }

            // Legacy Protocol v1 handling (hardened with composite cancel key & graceful TLS close)
            val input = DataInputStream(BufferedInputStream(tlsSocket.inputStream, 256 * 1024))
            val output = BufferedOutputStream(tlsSocket.outputStream, 256 * 1024)
            val local = identityProvider()

            val firstMessage = try {
                FerrashProtocol.readJsonFrame(input)
            } catch (e: ProtocolException) {
                runCatching {
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.Error("invalid_frame", e.message ?: "Invalid frame")
                    )
                }
                FerrashTls.closeGracefully(tlsSocket)
                return
            }

            when (firstMessage) {
                is ProtocolMessage.Hello -> {
                    val verifiedPeer = replyToHello(output, peerIp, local, firstMessage, authenticatedPeerFp)
                    if (verifiedPeer != null) {
                        onConnectionEvent(ConnectionEvent.IncomingPeerVerified(verifiedPeer))
                    }
                    FerrashTls.closeGracefully(tlsSocket)
                }
                is ProtocolMessage.TransferOffer -> {
                    if (firstMessage.senderId == local.deviceId) {
                        FerrashProtocol.writeJsonFrame(
                            output,
                            ProtocolMessage.TransferDecision(
                                transferId = firstMessage.transferId,
                                accepted = false,
                                reason = "Cannot transfer files to the same device."
                            )
                        )
                        FerrashTls.closeGracefully(tlsSocket)
                        return
                    }

                    val activePermit = limits.tryAcquireActiveTransfer()
                    if (activePermit == null) {
                        FerrashProtocol.writeJsonFrame(
                            output,
                            ProtocolMessage.TransferDecision(
                                transferId = firstMessage.transferId,
                                accepted = false,
                                reason = "Receiver has reached maximum concurrent transfers."
                            )
                        )
                        FerrashTls.closeGracefully(tlsSocket)
                        return
                    }

                    val compositeKey = CompositeTransferKey(
                        authenticatedPeerFp ?: "UNAUTH-$peerIp",
                        firstMessage.transferId
                    )
                    val cancelHandle = TransferCancelHandle().apply { attachSocket(tlsSocket) }
                    if (!compositeCancelRegistry.tryRegister(compositeKey, cancelHandle)) {
                        activePermit.close()
                        FerrashProtocol.writeJsonFrame(
                            output,
                            ProtocolMessage.TransferDecision(
                                transferId = firstMessage.transferId,
                                accepted = false,
                                reason = "Duplicate active transfer_id."
                            )
                        )
                        FerrashTls.closeGracefully(tlsSocket)
                        return
                    }
                    cancelRegistry.putIfAbsent(firstMessage.transferId, cancelHandle)

                    try {
                        val payload = IncomingOfferPayload(
                            transferId = firstMessage.transferId,
                            senderId = firstMessage.senderId,
                            senderName = firstMessage.senderName,
                            senderType = firstMessage.senderType,
                            senderIp = peerIp,
                            senderFingerprint = firstMessage.senderFingerprint,
                            authenticatedFingerprint = authenticatedPeerFp,
                            files = firstMessage.files
                        )
                        TransferReceiver.handleIncomingTransfer(
                            socket = tlsSocket,
                            input = input,
                            output = output,
                            offer = payload,
                            receiveReady = local.receiveReady,
                            storage = storageProvider(),
                            cancelHandle = cancelHandle,
                            onEvent = onTransferEvent,
                            receivePolicy = policyProvider?.invoke(),
                            onAutoAccepted = onAutoAccepted,
                            onFingerprintMismatch = onFingerprintMismatch
                        )
                    } finally {
                        compositeCancelRegistry.remove(compositeKey)
                        cancelRegistry.remove(firstMessage.transferId, cancelHandle)
                        activePermit.close()
                    }
                }
                else -> {
                    FerrashProtocol.writeJsonFrame(
                        output,
                        ProtocolMessage.Error(
                            code = "unexpected_message",
                            message = "Expected 'hello' or 'transfer_offer' as initial message."
                        )
                    )
                    FerrashTls.closeGracefully(tlsSocket)
                }
            }
        } catch (e: Exception) {
            FerrashDiagLog.log(
                "Listener",
                "TLS_HANDSHAKE_FAILURE",
                "peer_ip" to peerIp,
                "err" to (e.message ?: e.javaClass.simpleName)
            )
            runCatching { tlsSocket.close() }
        }
    }

    private fun replyToHello(
        output: BufferedOutputStream,
        peerIp: String,
        local: LocalIdentity,
        hello: ProtocolMessage.Hello,
        authenticatedPeerFp: String?
    ): Device? {
        val validId = FerrashProtocol.validateDeviceId(hello.deviceId)
        val validName = FerrashProtocol.sanitizeDeviceName(hello.deviceName)

        val (accepted, reason) = when {
            validId == local.deviceId -> false to "Cannot handshake with the same device."
            !FerrashProtocol.isCompatibleProtocol(hello.protocolVersion) ->
                false to "Protocol v${hello.protocolVersion} is not compatible with v${ProtocolConstants.PROTOCOL_VERSION}."
            else -> true to null
        }

        val ack = ProtocolMessage.HelloAck(
            deviceId = local.deviceId,
            deviceName = local.deviceName,
            deviceType = local.deviceType,
            protocolVersion = ProtocolConstants.PROTOCOL_VERSION,
            accepted = accepted,
            reason = reason,
            certFingerprint = local.certFingerprint.takeIf { it.isNotBlank() }
        )
        runCatching { FerrashProtocol.writeJsonFrame(output, ack) }
        if (!accepted) return null

        return Device(
            id = validId,
            name = validName,
            deviceType = hello.deviceType,
            ipAddress = peerIp,
            port = hello.listenPort,
            protocolVersion = hello.protocolVersion,
            status = ConnectionStatus.CONNECTED,
            certFingerprint = authenticatedPeerFp
        )
    }
}
