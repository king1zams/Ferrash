package com.ferrash.app.transfer

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.Device
import com.ferrash.app.domain.IncomingFileItem
import com.ferrash.app.domain.IncomingTransferRequest
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.domain.TransferDirection
import com.ferrash.app.domain.TransferStatus
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashConnection
import com.ferrash.app.network.FerrashDiagLog
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashProtocolV2
import com.ferrash.app.network.FerrashProtocolV2Exception
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FileEntryV2
import com.ferrash.app.network.FrameHeaderV2
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.MsgTypeV2
import com.ferrash.app.network.ProtocolMessage
import com.ferrash.app.network.ProtocolV2Constants
import com.ferrash.app.network.TlsIdentity
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.network.V2Frame
import com.ferrash.app.network.V2FrameBody
import com.ferrash.app.settings.TrustCheckResult
import com.ferrash.app.settings.TrustedDevice
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.File
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket

/** Background-readable receive policy decoupled from Compose UI lifecycle (V1-06 parity). */
data class ReceivePolicy(
    val receiveReady: Boolean = true,
    val autoAcceptEnabled: Boolean = false,
    val defaultConflictResolution: ConflictResolution = ConflictResolution.RENAME,
    val trustedDevices: List<TrustedDevice> = emptyList()
)

/**
 * Explicit bounded resource limits protecting Android receiver against connection/handshake/approval floods (V1-05).
 */
class ConnectionLimits(
    maxTcpConnections: Int = DEFAULT_MAX_TCP_CONNECTIONS,
    maxTlsHandshakes: Int = DEFAULT_MAX_TLS_HANDSHAKES,
    private val maxPerIp: Int = DEFAULT_MAX_PER_IP,
    maxPendingApprovals: Int = DEFAULT_MAX_PENDING_APPROVALS,
    maxActiveTransfers: Int = DEFAULT_MAX_ACTIVE_TRANSFERS
) {
    private val tcpSemaphore = Semaphore(maxTcpConnections.coerceAtLeast(1))
    private val handshakeSemaphore = Semaphore(maxTlsHandshakes.coerceAtLeast(1))
    private val pendingApprovalSemaphore = Semaphore(maxPendingApprovals.coerceAtLeast(1))
    private val activeTransferSemaphore = Semaphore(maxActiveTransfers.coerceIn(1, 8))
    private val perIpCounts = ConcurrentHashMap<String, AtomicInteger>()
    private val diskReserveLock = Any()
    private var reservedDiskBytes: Long = 0L

    fun tryAcquireTcp(peerIp: String): AutoCloseable? {
        if (!tcpSemaphore.tryAcquire()) return null
        val counter = perIpCounts.computeIfAbsent(peerIp) { AtomicInteger(0) }
        val current = counter.incrementAndGet()
        if (current > maxPerIp) {
            if (counter.decrementAndGet() <= 0) perIpCounts.remove(peerIp, counter)
            tcpSemaphore.release()
            return null
        }
        return AutoCloseable {
            if (counter.decrementAndGet() <= 0) perIpCounts.remove(peerIp, counter)
            tcpSemaphore.release()
        }
    }

    fun tryAcquireHandshake(): AutoCloseable? {
        if (!handshakeSemaphore.tryAcquire()) return null
        return AutoCloseable { handshakeSemaphore.release() }
    }

    fun tryAcquirePendingApproval(): AutoCloseable? {
        if (!pendingApprovalSemaphore.tryAcquire()) return null
        return AutoCloseable { pendingApprovalSemaphore.release() }
    }

    fun tryAcquireActiveTransfer(): AutoCloseable? {
        if (!activeTransferSemaphore.tryAcquire()) return null
        return AutoCloseable { activeTransferSemaphore.release() }
    }

    /**
     * Atomically checks and reserves `requiredBytes` against concurrent active transfers
     * (including both new offers and resumed transfers — R5 / F6).
     * Throws `FerrashProtocolV2Exception(INSUFFICIENT_STORAGE)` without mutating state if insufficient.
     */
    fun tryReserveDiskSpace(
        storage: TransferDestinationStorage,
        requiredBytes: Long
    ): AutoCloseable {
        if (requiredBytes <= 0L) return AutoCloseable {}
        synchronized(diskReserveLock) {
            if (Long.MAX_VALUE - reservedDiskBytes < requiredBytes) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.INSUFFICIENT_STORAGE,
                    "Concurrent reserved disk space overflows 64-bit limit."
                )
            }
            val totalNeeded = reservedDiskBytes + requiredBytes
            storage.checkSufficientStorage(totalNeeded)
            reservedDiskBytes = totalNeeded
        }
        val released = java.util.concurrent.atomic.AtomicBoolean(false)
        return AutoCloseable {
            if (released.compareAndSet(false, true)) {
                synchronized(diskReserveLock) {
                    reservedDiskBytes = (reservedDiskBytes - requiredBytes).coerceAtLeast(0L)
                }
            }
        }
    }

    fun currentReservedDiskBytes(): Long = synchronized(diskReserveLock) { reservedDiskBytes }

    companion object {
        const val DEFAULT_MAX_TCP_CONNECTIONS = 16
        const val DEFAULT_MAX_TLS_HANDSHAKES = 8
        const val DEFAULT_MAX_PER_IP = 4
        const val DEFAULT_MAX_PENDING_APPROVALS = 8
        const val DEFAULT_MAX_ACTIVE_TRANSFERS = 4
    }
}

/**
 * Composite cancellation registry keyed by `(authenticatedPeerFp, transferId)` (V1-04 fix).
 * Rejects duplicate active registrations instead of overwriting an existing transfer's handle.
 */
class CompositeCancelRegistry {
    private val entries = ConcurrentHashMap<String, TransferCancelHandle>()

    fun tryRegister(key: CompositeTransferKey, handle: TransferCancelHandle): Boolean {
        return entries.putIfAbsent(key.asKeyString(), handle) == null
    }

    fun remove(key: CompositeTransferKey) {
        entries.remove(key.asKeyString())
    }

    fun cancelByTransferId(transferId: String) {
        val suffix = ":$transferId"
        for ((k, handle) in entries) {
            if (k == transferId || k.endsWith(suffix)) {
                handle.cancel()
            }
        }
    }

    fun cancelAll() {
        for (handle in entries.values) {
            handle.cancel()
        }
        entries.clear()
    }
}

/** Client-side handle retained after an interrupted v2 transfer so a file can be safely resumed. */
data class ClientResumeHandleV2(
    val transferId: String,
    val resumeToken: String,
    val manifestSha256: String,
    val targetHost: String,
    val targetPort: Int,
    val targetName: String,
    val expectedFingerprint: String?,
    val files: List<Pair<TransferFileSource, FileEntryV2>>
)

data class V2SendOutcome(
    val finalState: V2TransferState,
    val transferId: String,
    val negotiatedChunkBytes: Int,
    val resumeHandle: ClientResumeHandleV2? = null,
    val errorCode: FerrashErrorCode? = null,
    val errorMessage: String? = null
)

data class V2ServerContext(
    val identityProvider: () -> LocalIdentity,
    val policyProvider: () -> ReceivePolicy,
    val storageProvider: () -> TransferDestinationStorage,
    val limits: ConnectionLimits,
    val cancelRegistry: CompositeCancelRegistry,
    val resumeStore: ResumeStore,
    val onConnectionEvent: (ConnectionEvent) -> Unit,
    val onTransferEvent: (TransferEvent) -> Unit,
    val onAutoAccepted: (senderName: String, summaryName: String) -> Unit = { _, _ -> },
    val onFingerprintMismatch: (senderName: String) -> Unit = {}
)

/**
 * Ferrash Protocol v2 transfer, resume, flow-control, and ALPN negotiation engine for Android.
 * Wire-compatible with `src/network/v2_engine.rs` on Windows.
 */
object V2TransferEngine {
    private const val WINDOW_REPLENISH_THRESHOLD = 512 * 1024
    private const val STREAM_BUFFER_SIZE = 256 * 1024
    private const val APPROVAL_POLL_SLICE_MS = 200
    // Absolute phase deadlines & progress watchdogs preventing slow-drip pinning (F9).
    private const val SESSION_IDLE_DEADLINE_MS = 60_000L
    private const val MANIFEST_PHASE_DEADLINE_MS = 30_000L
    private const val TRANSFER_PROGRESS_WINDOW_MS = 15_000L
    private const val MIN_PROGRESS_BYTES_PER_WINDOW = 16L * 1024L
    private const val MAX_SESSION_PINGS = 16
    private const val MAX_CONSECUTIVE_NON_DATA_FRAMES = 16
    private const val WINDOW_WAIT_DEADLINE_MS = 30_000L
    private const val MIN_USEFUL_WINDOW_CREDIT = 4 * 1024
    private const val MAX_CONSECUTIVE_TINY_CREDITS = 8

    private fun nextMsgId(counter: AtomicLong): Long {
        val next = counter.getAndIncrement()
        return if (next <= 0L) 1L else next
    }

    private fun checkMonotonicPeerMsgId(lastPeerMsgId: AtomicLong, incomingMsgId: Long) {
        val prev = lastPeerMsgId.get()
        if (incomingMsgId <= prev) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.MALFORMED_FRAME,
                "Non-monotonic peer msg_id: expected > $prev, got $incomingMsgId"
            )
        }
        lastPeerMsgId.set(incomingMsgId)
    }

    /**
     * Connects to a peer offering ALPN `["ferrash/2", "ferrash/1"]`.
     * - If the peer selects `ferrash/2`: executes v2 `SESSION_HELLO -> SESSION_ACK`.
     * - Otherwise (legacy v1 server): executes v1 `Hello -> HelloAck` on the same TLS 1.3 socket.
     */
    suspend fun connectAndHandshakeV2OrV1(
        host: String,
        port: Int,
        local: LocalIdentity,
        isManual: Boolean,
        expectedFingerprint: String? = null,
        clientIdentity: TlsIdentity? = null
    ): Result<Device> = withContext(Dispatchers.IO) {
        if (!ProtocolConstants.isValidPort(port)) {
            return@withContext Result.failure(IllegalArgumentException("Port harus 1024–65535."))
        }

        val tlsConn = try {
            FerrashTls.connectTls(
                host = host,
                port = port,
                connectTimeoutMs = FerrashConnection.CONNECT_TIMEOUT_MS,
                handshakeTimeoutMs = FerrashConnection.HANDSHAKE_TIMEOUT_MS,
                expectedFingerprint = expectedFingerprint,
                clientIdentity = clientIdentity,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V2, ProtocolV2Constants.ALPN_V1)
            )
        } catch (e: Exception) {
            return@withContext Result.failure(
                Exception("Gagal membuka koneksi TLS 1.3 ke $host:$port: ${e.message}", e)
            )
        }

        return@withContext try {
            val device = completeHandshakeOnEstablishedTls(
                tlsConn = tlsConn,
                host = host,
                candidateIps = listOf(host),
                port = port,
                local = local,
                isManual = isManual
            )
            Result.success(device)
        } catch (e: SocketTimeoutException) {
            Result.failure(Exception("Handshake ke $host:$port timeout.", e))
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Completes Ferrash v2 (`SESSION_HELLO -> SESSION_ACK`) or legacy v1 (`Hello -> HelloAck`)
     * application handshake over an already-established TLS 1.3 socket and closes it gracefully.
     */
    fun completeHandshakeOnEstablishedTls(
        tlsConn: com.ferrash.app.network.TlsClientConnection,
        host: String,
        candidateIps: List<String>,
        port: Int,
        local: LocalIdentity,
        isManual: Boolean
    ): Device {
        val socket = tlsConn.socket
        try {
            socket.soTimeout = FerrashConnection.HANDSHAKE_TIMEOUT_MS
            val input = DataInputStream(BufferedInputStream(socket.inputStream, 64 * 1024))
            val output = BufferedOutputStream(socket.outputStream, 64 * 1024)

            if (tlsConn.negotiatedAlpn == ProtocolV2Constants.ALPN_V2) {
                val msgId = AtomicLong(1L)
                val hello = V2FrameBody.SessionHello(
                    protocolMinor = ProtocolV2Constants.PROTOCOL_V2_MINOR,
                    deviceId = local.deviceId,
                    deviceName = local.deviceName,
                    deviceType = local.deviceType,
                    listenPort = local.listenPort,
                    clientNonce = FerrashTls.generateCsprngHex256(),
                    minChunkBytes = ProtocolV2Constants.MIN_CHUNK_BYTES,
                    preferredChunkBytes = ProtocolV2Constants.PREFERRED_CHUNK_BYTES,
                    maxChunkBytes = ProtocolV2Constants.MAX_CHUNK_BYTES
                )
                val helloMsgId = nextMsgId(msgId)
                FerrashProtocolV2.writeJsonFrame(
                    output, MsgTypeV2.SESSION_HELLO, 0, 0L, helloMsgId, hello
                )
                val scratch = ByteArray(ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
                val reply = FerrashProtocolV2.readFrameInto(input, scratch, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
                return when (val body = reply.body) {
                    is V2FrameBody.SessionAck -> {
                        if (body.inReplyTo != helloMsgId) {
                            throw FerrashProtocolV2Exception(
                                FerrashErrorCode.UNEXPECTED_MESSAGE,
                                "SESSION_ACK in_reply_to does not match SESSION_HELLO msg_id."
                            )
                        }
                        if (!body.accepted) {
                            throw FerrashProtocolV2Exception(
                                FerrashErrorCode.fromCode(body.errorCode ?: 0) ?: FerrashErrorCode.AUTH_FAILED,
                                body.reason ?: "Perangkat menolak handshake."
                            )
                        }
                        if (body.deviceId == local.deviceId) {
                            throw IllegalStateException("Alamat ini adalah perangkat Anda sendiri.")
                        }
                        runCatching {
                            FerrashProtocolV2.writeJsonFrame(
                                output,
                                MsgTypeV2.SESSION_CLOSE,
                                ProtocolV2Constants.FLAG_END_STREAM,
                                0L,
                                nextMsgId(msgId),
                                V2FrameBody.SessionClose("handshake_complete")
                            )
                        }
                        val safeName = FerrashProtocol.sanitizeDeviceName(body.deviceName)
                        val safeId = FerrashProtocol.validateDeviceId(body.deviceId)
                        Device(
                            id = safeId,
                            name = safeName,
                            deviceType = body.deviceType,
                            ipAddress = host,
                            candidateIps = candidateIps,
                            port = port,
                            protocolVersion = "2.${body.protocolMinor}",
                            status = ConnectionStatus.CONNECTED,
                            isManual = isManual,
                            certFingerprint = tlsConn.peerFingerprintHex,
                            receiveReady = body.receiveReady
                        )
                    }
                    is V2FrameBody.Error -> {
                        val code = FerrashErrorCode.fromCode(body.errorCode) ?: FerrashErrorCode.UNEXPECTED_MESSAGE
                        throw FerrashProtocolV2Exception(code, body.message)
                    }
                    else -> throw FerrashProtocolV2Exception(FerrashErrorCode.UNEXPECTED_MESSAGE, "Expected SESSION_ACK")
                }
            } else {
                // Legacy v1 handshake on the already-open TLS 1.3 connection.
                val hello = ProtocolMessage.Hello(
                    deviceId = local.deviceId,
                    deviceName = local.deviceName,
                    deviceType = local.deviceType,
                    protocolVersion = ProtocolConstants.PROTOCOL_VERSION,
                    listenPort = local.listenPort,
                    certFingerprint = local.certFingerprint.takeIf { it.isNotBlank() }
                )
                FerrashProtocol.writeJsonFrame(output, hello)
                return when (val reply = FerrashProtocol.readJsonFrame(input)) {
                    is ProtocolMessage.HelloAck -> {
                        if (!reply.accepted) {
                            throw IllegalStateException(reply.reason ?: "Perangkat menolak handshake.")
                        }
                        if (reply.deviceId == local.deviceId) {
                            throw IllegalStateException("Alamat ini adalah perangkat Anda sendiri.")
                        }
                        val safeName = FerrashProtocol.sanitizeDeviceName(reply.deviceName)
                        val safeId = FerrashProtocol.validateDeviceId(reply.deviceId)
                        Device(
                            id = safeId,
                            name = safeName,
                            deviceType = reply.deviceType,
                            ipAddress = host,
                            candidateIps = candidateIps,
                            port = port,
                            protocolVersion = reply.protocolVersion,
                            status = ConnectionStatus.CONNECTED,
                            isManual = isManual,
                            certFingerprint = tlsConn.peerFingerprintHex
                        )
                    }
                    is ProtocolMessage.Error -> throw IllegalStateException(reply.message)
                    else -> throw IllegalStateException("Unexpected handshake response from $host:$port.")
                }
            }
        } finally {
            FerrashTls.closeGracefully(socket)
        }
    }

    /**
     * Handles an accepted TLS 1.3 server connection that negotiated ALPN `"ferrash/2"`.
     */
    suspend fun handleIncomingV2Stream(
        socket: SSLSocket,
        peerIp: String,
        authenticatedPeerFp: String?,
        ctx: V2ServerContext
    ) = withContext(Dispatchers.IO) {
        val msgId = AtomicLong(1L)
        val input = DataInputStream(BufferedInputStream(socket.inputStream, STREAM_BUFFER_SIZE))
        val output = BufferedOutputStream(socket.outputStream, STREAM_BUFFER_SIZE)
        val local = ctx.identityProvider()
        val policy = ctx.policyProvider()
        val chunkBuf = ByteArray(ProtocolV2Constants.MAX_CHUNK_BYTES)

        try {
            socket.soTimeout = FerrashConnection.HANDSHAKE_TIMEOUT_MS
            val firstFrame = try {
                FerrashProtocolV2.readFrameInto(input, chunkBuf, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            } catch (e: FerrashProtocolV2Exception) {
                sendV2Error(output, 0L, nextMsgId(msgId), e.errorCode, e.message ?: "Malformed frame")
                return@withContext
            }

            val peerHello = when (val b = firstFrame.body) {
                is V2FrameBody.SessionHello -> b
                else -> {
                    sendV2Error(output, 0L, nextMsgId(msgId), FerrashErrorCode.UNEXPECTED_MESSAGE, "Expected SESSION_HELLO")
                    return@withContext
                }
            }

            val negotiatedChunk = try {
                FerrashProtocolV2.negotiateChunkSize(
                    clientMin = peerHello.minChunkBytes,
                    clientPref = peerHello.preferredChunkBytes,
                    clientMax = peerHello.maxChunkBytes,
                    serverMin = ProtocolV2Constants.MIN_CHUNK_BYTES,
                    serverPref = ProtocolV2Constants.PREFERRED_CHUNK_BYTES,
                    serverMax = ProtocolV2Constants.MAX_CHUNK_BYTES
                )
            } catch (e: FerrashProtocolV2Exception) {
                sendV2Error(output, 0L, nextMsgId(msgId), e.errorCode, e.message ?: "Invalid chunk range")
                return@withContext
            }

            val sameDevice = peerHello.deviceId == local.deviceId
            val ack = V2FrameBody.SessionAck(
                inReplyTo = firstFrame.header.msgId,
                protocolMinor = ProtocolV2Constants.PROTOCOL_V2_MINOR,
                accepted = !sameDevice,
                deviceId = local.deviceId,
                deviceName = local.deviceName,
                deviceType = local.deviceType,
                serverNonce = FerrashTls.generateCsprngHex256(),
                sessionId = "sess-${UUID.randomUUID().toString().take(12)}",
                negotiatedChunkBytes = negotiatedChunk,
                receiveReady = policy.receiveReady,
                errorCode = if (sameDevice) FerrashErrorCode.AUTH_FAILED.code else null,
                reason = if (sameDevice) "Cannot connect to the same device." else null
            )
            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.SESSION_ACK, 0, 0L, nextMsgId(msgId), ack
            )
            if (sameDevice) return@withContext

            if (authenticatedPeerFp != null) {
                val verified = Device(
                    id = FerrashProtocol.validateDeviceId(peerHello.deviceId),
                    name = FerrashProtocol.sanitizeDeviceName(peerHello.deviceName),
                    deviceType = peerHello.deviceType,
                    ipAddress = peerIp,
                    port = peerHello.listenPort,
                    protocolVersion = "2.${peerHello.protocolMinor}",
                    status = ConnectionStatus.CONNECTED,
                    certFingerprint = authenticatedPeerFp,
                    receiveReady = true
                )
                ctx.onConnectionEvent(ConnectionEvent.IncomingPeerVerified(verified))
            }

            val lastPeerMsgId = AtomicLong(firstFrame.header.msgId)
            val idleDeadlineMs = System.currentTimeMillis() + SESSION_IDLE_DEADLINE_MS
            var pingCount = 0

            // Session command dispatch loop with absolute deadline not reset by PING (F9) + monotonic msg_id (F15).
            while (true) {
                val remainingMs = idleDeadlineMs - System.currentTimeMillis()
                if (remainingMs <= 0L) break
                socket.soTimeout = remainingMs.coerceAtMost(STREAM_IO_TIMEOUT_MS.toLong()).toInt().coerceAtLeast(1)
                val nextFrame = try {
                    FerrashProtocolV2.readFrameInto(input, chunkBuf, negotiatedChunk)
                } catch (_: EOFException) {
                    break
                } catch (_: SocketTimeoutException) {
                    break
                } catch (e: FerrashProtocolV2Exception) {
                    sendV2Error(output, 0L, nextMsgId(msgId), e.errorCode, e.message ?: "Protocol error")
                    break
                }
                try {
                    checkMonotonicPeerMsgId(lastPeerMsgId, nextFrame.header.msgId)
                } catch (e: FerrashProtocolV2Exception) {
                    sendV2Error(output, nextFrame.header.streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Non-monotonic msg_id")
                    break
                }

                when (val body = nextFrame.body) {
                    is V2FrameBody.Ping -> {
                        pingCount++
                        if (pingCount > MAX_SESSION_PINGS) {
                            sendV2Error(output, 0L, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Too many PING frames on idle session.")
                            break
                        }
                        writePong(output, nextMsgId(msgId), body.data)
                    }
                    is V2FrameBody.SessionClose -> {
                        break
                    }
                    is V2FrameBody.TransferOffer -> {
                        handleTransferOfferV2(
                            socket = socket,
                            input = input,
                            output = output,
                            streamId = nextFrame.header.streamId,
                            offer = body,
                            peerHello = peerHello,
                            peerIp = peerIp,
                            authenticatedPeerFp = authenticatedPeerFp,
                            negotiatedChunk = negotiatedChunk,
                            chunkBuf = chunkBuf,
                            msgId = msgId,
                            lastPeerMsgId = lastPeerMsgId,
                            ctx = ctx
                        )
                        break
                    }
                    is V2FrameBody.ResumeRequest -> {
                        handleResumeRequestV2(
                            socket = socket,
                            input = input,
                            output = output,
                            streamId = nextFrame.header.streamId,
                            req = body,
                            peerHello = peerHello,
                            authenticatedPeerFp = authenticatedPeerFp,
                            negotiatedChunk = negotiatedChunk,
                            chunkBuf = chunkBuf,
                            msgId = msgId,
                            lastPeerMsgId = lastPeerMsgId,
                            ctx = ctx
                        )
                        break
                    }
                    else -> {
                        sendV2Error(
                            output,
                            nextFrame.header.streamId,
                            nextMsgId(msgId),
                            FerrashErrorCode.UNEXPECTED_MESSAGE,
                            "Unexpected frame ${nextFrame.header.msgType} on v2 session."
                        )
                        break
                    }
                }
            }
        } catch (e: Exception) {
            FerrashDiagLog.log("v2_server", "session_ended", "peer_ip" to peerIp, "reason" to (e.javaClass.simpleName))
        } finally {
            FerrashTls.closeGracefully(socket)
        }
    }

    private suspend fun handleTransferOfferV2(
        socket: SSLSocket,
        input: DataInputStream,
        output: BufferedOutputStream,
        streamId: Long,
        offer: V2FrameBody.TransferOffer,
        peerHello: V2FrameBody.SessionHello,
        peerIp: String,
        authenticatedPeerFp: String?,
        negotiatedChunk: Int,
        chunkBuf: ByteArray,
        msgId: AtomicLong,
        lastPeerMsgId: AtomicLong,
        ctx: V2ServerContext
    ) {
        val sm = TransferStateMachine(V2TransferState.AUTHENTICATING)
        sm.transition(V2TransferState.OFFER_SENT)

        // 1. Assemble inline or paginated manifest under absolute manifest deadline (F9) BEFORE approval/disk ops.
        val manifestDeadlineMs = System.currentTimeMillis() + MANIFEST_PHASE_DEADLINE_MS
        val files: List<FileEntryV2> = if (offer.manifestPages == 0) {
            offer.files
        } else {
            val collected = ArrayList<FileEntryV2>(offer.totalFiles)
            var totalManifestBytes = 0
            for (expectedPage in 0 until offer.manifestPages) {
                val remainingMs = manifestDeadlineMs - System.currentTimeMillis()
                if (remainingMs <= 0L) {
                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.TRANSFER_INTERRUPTED, "Timed out receiving MANIFEST_PAGE.")
                    return
                }
                val pageFrame = try {
                    socket.soTimeout = remainingMs.coerceAtMost(STREAM_IO_TIMEOUT_MS.toLong()).toInt().coerceAtLeast(1)
                    FerrashProtocolV2.readFrameInto(input, chunkBuf, negotiatedChunk)
                } catch (e: FerrashProtocolV2Exception) {
                    sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Invalid manifest page")
                    return
                }
                try {
                    checkMonotonicPeerMsgId(lastPeerMsgId, pageFrame.header.msgId)
                } catch (e: FerrashProtocolV2Exception) {
                    sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Non-monotonic msg_id")
                    return
                }
                totalManifestBytes += pageFrame.header.payloadLen
                if (totalManifestBytes > ProtocolV2Constants.MAX_MANIFEST_TOTAL_BYTES) {
                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Manifest exceeds 2 MiB")
                    return
                }
                val page = pageFrame.body as? V2FrameBody.ManifestPage ?: run {
                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.UNEXPECTED_MESSAGE, "Expected MANIFEST_PAGE")
                    return
                }
                if (page.transferId != offer.transferId || page.pageIndex != expectedPage || page.totalPages != offer.manifestPages) {
                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Manifest page mismatch")
                    return
                }
                // Reject manifest entry amplification immediately before materializing excess entries (F5).
                if (page.files.size > offer.totalFiles - collected.size) {
                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Paginated manifest entries exceed declared total_files")
                    return
                }
                collected.addAll(page.files)
            }
            if (collected.size != offer.totalFiles) {
                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Assembled file count mismatch")
                return
            }
            var sumBytes = 0L
            for ((idx, entry) in collected.withIndex()) {
                if (entry.index != idx) {
                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Non-contiguous manifest index")
                    return
                }
                try {
                    FerrashProtocolV2.validateFileEntry(entry)
                } catch (e: FerrashProtocolV2Exception) {
                    sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Invalid path")
                    return
                }
                if (Long.MAX_VALUE - sumBytes < entry.sizeBytes) {
                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Total bytes overflow")
                    return
                }
                sumBytes += entry.sizeBytes
            }
            if (sumBytes != offer.totalBytes) {
                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Total bytes mismatch")
                return
            }
            if (!FerrashProtocolV2.computeManifestSha256(collected).equals(offer.manifestSha256, ignoreCase = true)) {
                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.INTEGRITY_MISMATCH, "Manifest SHA-256 mismatch")
                return
            }
            collected
        }

        val summaryName = summarizeFileNames(files.map { it.name })
        val totalBytes = offer.totalBytes
        val policy = ctx.policyProvider()
        val storage = ctx.storageProvider()

        // Pre-approval manifest collision, 255B component, Unicode NFC, file-vs-dir, & real destination PATH_MAX validation (F12 / T3).
        val manifestCollisionErr = ProtocolConstants.validateManifestPathsAndCollisions(
            entries = files.map { it.name to it.relativePath },
            basePathByteLength = storage.destinationBasePathByteLength()
        )
        if (manifestCollisionErr != null) {
            sendV2Reject(
                output,
                streamId,
                nextMsgId(msgId),
                offer.transferId,
                FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                manifestCollisionErr
            )
            return
        }

        if (!policy.receiveReady) {
            sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, FerrashErrorCode.RECEIVER_UNAVAILABLE, "Receiver is currently paused.")
            return
        }

        val trustCheck = TrustedDevice.verifyIdentity(policy.trustedDevices, peerHello.deviceId, authenticatedPeerFp)
        if (trustCheck == TrustCheckResult.FINGERPRINT_MISMATCH) {
            ctx.onFingerprintMismatch(peerHello.deviceName)
            sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, FerrashErrorCode.FINGERPRINT_MISMATCH, "Trusted device certificate fingerprint mismatch.")
            return
        }

        val activeTransferPermit = ctx.limits.tryAcquireActiveTransfer()
        if (activeTransferPermit == null) {
            sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, FerrashErrorCode.RECEIVER_UNAVAILABLE, "Receiver has reached maximum concurrent transfers.")
            return
        }

        val compositeKey = CompositeTransferKey(authenticatedPeerFp ?: "UNAUTH-$peerIp", offer.transferId)
        val cancelHandle = TransferCancelHandle().apply { attachSocket(socket) }
        if (!ctx.cancelRegistry.tryRegister(compositeKey, cancelHandle)) {
            activeTransferPermit.close()
            sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, FerrashErrorCode.DUPLICATE_TRANSFER, "Duplicate active transfer_id.")
            return
        }

        var diskReservation: AutoCloseable? = null
        try {
            // 2. Atomic storage capacity reservation BEFORE approval / writing (F6 / R5)
            diskReservation = try {
                ctx.limits.tryReserveDiskSpace(storage, totalBytes)
            } catch (e: FerrashProtocolV2Exception) {
                sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, e.errorCode, e.message ?: "Insufficient storage.")
                emitFailed(ctx.onTransferEvent, offer.transferId, TransferDirection.RECEIVED, peerHello.deviceName, summaryName, totalBytes, e.message ?: "Insufficient storage")
                return
            }

            // 3. Background Auto Accept OR user approval with concurrent sender-cancel detection (V1-06, V1-08)
            val approval: IncomingApproval = if (policy.autoAcceptEnabled && trustCheck == TrustCheckResult.TRUSTED) {
                ctx.onAutoAccepted(peerHello.deviceName, summaryName)
                IncomingApproval(accepted = true, conflictResolution = policy.defaultConflictResolution)
            } else {
                val pendingPermit = ctx.limits.tryAcquirePendingApproval()
                if (pendingPermit == null) {
                    sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, FerrashErrorCode.RECEIVER_UNAVAILABLE, "Too many pending transfer requests.")
                    return
                }
                pendingPermit.use {
                    sm.transition(V2TransferState.WAITING_FOR_APPROVAL)
                    val conflicts = storage.findExistingConflictsWithPaths(files.map { it.name to it.relativePath })
                    val uiRequest = IncomingTransferRequest(
                        id = offer.transferId,
                        senderId = peerHello.deviceId,
                        senderName = peerHello.deviceName,
                        senderType = peerHello.deviceType,
                        senderIp = peerIp,
                        senderFingerprintShort = ProtocolConstants.formatShortFingerprint(authenticatedPeerFp),
                        authenticatedFingerprint = authenticatedPeerFp,
                        files = files.map { IncomingFileItem(it.relativePath ?: it.name, it.sizeBytes) },
                        conflictingFiles = conflicts,
                        selectedConflictResolution = policy.defaultConflictResolution,
                        trustSender = false
                    )
                    val decisionDeferred = CompletableDeferred<IncomingApproval>()
                    ctx.onTransferEvent(TransferEvent.IncomingOffer(IncomingOfferHandle(uiRequest, decisionDeferred)))

                    val senderCancelReason = AtomicReference<String?>(null)
                    val resolvedApproval = awaitApprovalWithSenderCancelWatch(
                        socket = socket,
                        input = input,
                        output = output,
                        chunkBuf = chunkBuf,
                        negotiatedChunk = negotiatedChunk,
                        msgId = msgId,
                        decisionDeferred = decisionDeferred,
                        cancelHandle = cancelHandle,
                        senderCancelReason = senderCancelReason
                    )

                    val remoteCancel = senderCancelReason.get()
                    if (remoteCancel != null) {
                        sm.cancel()
                        emitCancelled(ctx.onTransferEvent, offer.transferId, TransferDirection.RECEIVED, peerHello.deviceName, summaryName, totalBytes, remoteCancel)
                        return
                    }
                    if (resolvedApproval == null) {
                        sm.transition(V2TransferState.EXPIRED)
                        sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, FerrashErrorCode.APPROVAL_TIMEOUT, "Transfer approval timed out.")
                        emitCancelled(ctx.onTransferEvent, offer.transferId, TransferDirection.RECEIVED, peerHello.deviceName, summaryName, totalBytes, "Permintaan transfer kedaluwarsa.")
                        return
                    }
                    resolvedApproval
                }
            }

            if (!approval.accepted) {
                sm.transition(V2TransferState.REJECTED)
                val reason = approval.reason ?: "Transfer rejected by receiver."
                sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, FerrashErrorCode.RECEIVER_REJECTED, reason)
                emitCancelled(ctx.onTransferEvent, offer.transferId, TransferDirection.RECEIVED, peerHello.deviceName, summaryName, totalBytes, reason)
                return
            }

            if (approval.conflictResolution == ConflictResolution.CANCEL) {
                val liveConflicts = storage.findExistingConflictsWithPaths(files.map { it.name to it.relativePath })
                if (liveConflicts.isNotEmpty()) {
                    sm.transition(V2TransferState.REJECTED)
                    val reason = "Cancelled because '${liveConflicts.first()}' already exists."
                    sendV2Reject(output, streamId, nextMsgId(msgId), offer.transferId, FerrashErrorCode.RECEIVER_REJECTED, reason)
                    emitCancelled(ctx.onTransferEvent, offer.transferId, TransferDirection.RECEIVED, peerHello.deviceName, summaryName, totalBytes, reason)
                    return
                }
            }

            sm.transition(V2TransferState.ACCEPTED)

            // 4. Create persisted ResumeSessionRecord when sender is mTLS-authenticated
            val resumeRecord: ResumeSessionRecord? = authenticatedPeerFp?.let { authFp ->
                ctx.resumeStore.createSession(
                    peerFingerprint = authFp,
                    transferId = offer.transferId,
                    manifestSha256 = offer.manifestSha256,
                    conflictResolution = approval.conflictResolution,
                    fileSpecs = files.map { Triple(it.index, it.name, it.relativePath to it.sizeBytes) }
                )
            }

            socket.soTimeout = STREAM_IO_TIMEOUT_MS
            val decisionMsg = V2FrameBody.TransferDecision(
                transferId = offer.transferId,
                accepted = true,
                initialWindowBytes = ProtocolV2Constants.INITIAL_CREDIT_WINDOW,
                maxInFlightFiles = 1,
                resumeToken = resumeRecord?.resumeToken,
                resumeExpiresUnix = resumeRecord?.expiresAtUnix
            )
            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.TRANSFER_DECISION, 0, streamId, nextMsgId(msgId), decisionMsg
            )

            sm.transition(V2TransferState.TRANSFERRING)
            val tracker = SpeedTracker()
            val overallReceived = AtomicLong(0L)
            val savedLabels = ArrayList<String>(files.size)
            val completedHashes = ArrayList<Pair<Int, String>>(files.size)

            for (entry in files) {
                val partFile = resumeRecord?.files?.firstOrNull { it.fileIndex == entry.index }
                    ?.let { File(it.tempPartPath) }
                val outcome = receiveSingleV2File(
                    socket = socket,
                    input = input,
                    output = output,
                    streamId = streamId,
                    transferId = offer.transferId,
                    peerName = peerHello.deviceName,
                    totalBytes = totalBytes,
                    totalFiles = files.size,
                    entry = entry,
                    storage = storage,
                    conflictResolution = approval.conflictResolution,
                    resumePartFile = partFile,
                    startOffset = 0L,
                    initialHasher = MessageDigest.getInstance("SHA-256"),
                    negotiatedChunk = negotiatedChunk,
                    chunkBuf = chunkBuf,
                    cancelHandle = cancelHandle,
                    tracker = tracker,
                    overallReceived = overallReceived,
                    msgId = msgId,
                    lastPeerMsgId = lastPeerMsgId,
                    onEvent = ctx.onTransferEvent
                )
                when (outcome) {
                    is ReceiveFileOutcome.Committed -> {
                        if (resumeRecord != null) {
                            ctx.resumeStore.markFileCompleted(compositeKey, entry.index, outcome.savedLabel, outcome.sha256)
                        }
                        savedLabels.add(outcome.savedLabel)
                        completedHashes.add(entry.index to outcome.sha256)
                    }
                    is ReceiveFileOutcome.Cancelled -> {
                        if (outcome.keepPartial) {
                            sm.transition(V2TransferState.INTERRUPTED)
                            emitInterrupted(
                                ctx.onTransferEvent,
                                offer.transferId,
                                TransferDirection.RECEIVED,
                                peerHello.deviceName,
                                summaryName,
                                overallReceived.get(),
                                totalBytes,
                                canResume = false,
                                error = outcome.reason,
                                isPaused = true
                            )
                        } else {
                            sm.cancel()
                            ctx.resumeStore.discardSession(compositeKey, deletePartFiles = true)
                            emitCancelled(ctx.onTransferEvent, offer.transferId, TransferDirection.RECEIVED, peerHello.deviceName, summaryName, totalBytes, outcome.reason)
                        }
                        return
                    }
                    is ReceiveFileOutcome.Interrupted -> {
                        sm.transition(V2TransferState.INTERRUPTED)
                        // Preserve .part & ResumeSessionRecord so sender can resume on reconnect!
                        emitInterrupted(
                            ctx.onTransferEvent,
                            offer.transferId,
                            TransferDirection.RECEIVED,
                            peerHello.deviceName,
                            summaryName,
                            overallReceived.get(),
                            totalBytes,
                            canResume = resumeRecord != null,
                            error = outcome.message
                        )
                        return
                    }
                    is ReceiveFileOutcome.FatalFailed -> {
                        sm.transition(V2TransferState.FAILED)
                        ctx.resumeStore.discardSession(compositeKey, deletePartFiles = true)
                        emitFailed(ctx.onTransferEvent, offer.transferId, TransferDirection.RECEIVED, peerHello.deviceName, summaryName, totalBytes, outcome.message)
                        return
                    }
                }
            }

            // 5. Verify batch TRANSFER_COMPLETE -> TRANSFER_COMPLETE_ACK
            val expectedTransferSha = FerrashProtocolV2.computeTransferSha256(completedHashes)
            val completeFrame = runCatching {
                socket.soTimeout = STREAM_IO_TIMEOUT_MS
                FerrashProtocolV2.readFrameInto(input, chunkBuf, negotiatedChunk)
            }.getOrNull()

            val tc = completeFrame?.body as? V2FrameBody.TransferComplete
            if (tc != null) {
                val ok = tc.transferId == offer.transferId &&
                    tc.filesSent == files.size &&
                    tc.transferSha256.equals(expectedTransferSha, ignoreCase = true)
                val ackMsg = V2FrameBody.TransferCompleteAck(
                    transferId = offer.transferId,
                    verifiedFiles = completedHashes.size,
                    ok = ok,
                    errorCode = if (ok) null else FerrashErrorCode.INTEGRITY_MISMATCH.code
                )
                runCatching {
                    FerrashProtocolV2.writeJsonFrame(
                        output, MsgTypeV2.TRANSFER_COMPLETE_ACK, ProtocolV2Constants.FLAG_END_STREAM, streamId, nextMsgId(msgId), ackMsg
                    )
                }
                if (!ok) {
                    ctx.resumeStore.discardSession(compositeKey, deletePartFiles = true)
                    emitFailed(ctx.onTransferEvent, offer.transferId, TransferDirection.RECEIVED, peerHello.deviceName, summaryName, totalBytes, "Transfer-level SHA-256 mismatch.")
                    return
                }
            }

            sm.transition(V2TransferState.VERIFYING)
            sm.transition(V2TransferState.COMMITTING)
            sm.transition(V2TransferState.COMPLETED)
            ctx.resumeStore.discardSession(compositeKey, deletePartFiles = false)
            ctx.onTransferEvent(
                TransferEvent.Completed(
                    transferId = offer.transferId,
                    direction = TransferDirection.RECEIVED,
                    peerName = peerHello.deviceName,
                    summaryName = summaryName,
                    totalBytes = totalBytes,
                    savedLabels = savedLabels
                )
            )
        } finally {
            diskReservation?.close()
            ctx.cancelRegistry.remove(compositeKey)
            activeTransferPermit.close()
        }
    }

    private suspend fun handleResumeRequestV2(
        socket: SSLSocket,
        input: DataInputStream,
        output: BufferedOutputStream,
        streamId: Long,
        req: V2FrameBody.ResumeRequest,
        peerHello: V2FrameBody.SessionHello,
        authenticatedPeerFp: String?,
        negotiatedChunk: Int,
        chunkBuf: ByteArray,
        msgId: AtomicLong,
        lastPeerMsgId: AtomicLong,
        ctx: V2ServerContext
    ) {
        if (authenticatedPeerFp == null) {
            sendResumeReject(output, streamId, nextMsgId(msgId), req.transferId, req.fileIndex, FerrashErrorCode.AUTH_FAILED, "Resume requires mTLS client certificate authentication.")
            return
        }
        val policy = ctx.policyProvider()
        if (!policy.receiveReady) {
            sendResumeReject(output, streamId, nextMsgId(msgId), req.transferId, req.fileIndex, FerrashErrorCode.RECEIVER_UNAVAILABLE, "Receiver is currently paused.")
            return
        }

        val key = CompositeTransferKey(authenticatedPeerFp, req.transferId)
        val trust = TrustedDevice.verifyIdentity(policy.trustedDevices, peerHello.deviceId, authenticatedPeerFp)
        val peerRevoked = trust == TrustCheckResult.FINGERPRINT_MISMATCH

        // Enforce active transfer concurrency permit identically to new transfers (R5 / F6).
        val activeTransferPermit = ctx.limits.tryAcquireActiveTransfer()
        if (activeTransferPermit == null) {
            sendResumeReject(output, streamId, nextMsgId(msgId), req.transferId, req.fileIndex, FerrashErrorCode.RECEIVER_UNAVAILABLE, "Receiver has reached maximum concurrent transfers.")
            return
        }

        val resumeLock = try {
            ctx.resumeStore.acquireResumeLock(key)
        } catch (e: FerrashProtocolV2Exception) {
            activeTransferPermit.close()
            sendResumeReject(output, streamId, nextMsgId(msgId), req.transferId, req.fileIndex, e.errorCode, e.message ?: "Resume already in progress.")
            return
        }

        activeTransferPermit.use {
        resumeLock.use {
            val verified = try {
                ctx.resumeStore.validateAndHashPartial(
                    key = key,
                    providedToken = req.resumeToken,
                    providedManifestSha256 = req.manifestSha256,
                    fileIndex = req.fileIndex,
                    expectedSizeBytes = req.expectedSizeBytes,
                    peerRevoked = peerRevoked
                )
            } catch (e: FerrashProtocolV2Exception) {
                sendResumeReject(output, streamId, nextMsgId(msgId), req.transferId, req.fileIndex, e.errorCode, e.message ?: "Resume validation failed.")
                return
            }

            // Reserve disk space ONLY for remaining unwritten bytes (do NOT double-count already-written prefix — R5).
            val storage = ctx.storageProvider()
            val remainingBytes = (verified.fileEntry.expectedSize - verified.resumeOffset).coerceAtLeast(0L)
            val diskReservation = try {
                ctx.limits.tryReserveDiskSpace(storage, remainingBytes)
            } catch (e: FerrashProtocolV2Exception) {
                sendResumeReject(output, streamId, nextMsgId(msgId), req.transferId, req.fileIndex, e.errorCode, e.message ?: "Insufficient storage for remaining bytes.")
                return
            }

            diskReservation.use {

            // Send RESUME_ACCEPT with exact resume_offset and verified prefix_sha256
            val acceptMsgId = nextMsgId(msgId)
            val accept = V2FrameBody.ResumeAccept(
                transferId = req.transferId,
                fileIndex = req.fileIndex,
                resumeOffset = verified.resumeOffset,
                prefixSha256 = verified.prefixSha256,
                initialWindowBytes = ProtocolV2Constants.INITIAL_CREDIT_WINDOW
            )
            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.RESUME_ACCEPT, 0, streamId, acceptMsgId, accept
            )

            // Await sender RESUME_STATUS confirming local source prefix matches
            socket.soTimeout = STREAM_IO_TIMEOUT_MS
            val statusFrame = try {
                FerrashProtocolV2.readFrameInto(input, chunkBuf, negotiatedChunk)
            } catch (_: Exception) {
                return
            }
            try {
                checkMonotonicPeerMsgId(lastPeerMsgId, statusFrame.header.msgId)
            } catch (e: FerrashProtocolV2Exception) {
                sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Non-monotonic msg_id")
                return
            }
            val status = statusFrame.body as? V2FrameBody.ResumeStatus ?: run {
                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.UNEXPECTED_MESSAGE, "Expected RESUME_STATUS")
                return
            }
            // Compatible R10 check: if peer supplies `in_reply_to`, reject mismatch against RESUME_ACCEPT msg_id.
            if (status.inReplyTo != null && status.inReplyTo != acceptMsgId) {
                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.UNEXPECTED_MESSAGE, "RESUME_STATUS in_reply_to mismatch")
                return
            }

            if (status.transferId != req.transferId ||
                status.fileIndex != req.fileIndex ||
                !status.prefixMatched ||
                status.resumeOffset != verified.resumeOffset
            ) {
                runCatching { File(verified.fileEntry.tempPartPath).delete() }
                ctx.resumeStore.discardSession(key, deletePartFiles = true)
                sendResumeReject(output, streamId, nextMsgId(msgId), req.transferId, req.fileIndex, FerrashErrorCode.RESUME_PREFIX_MISMATCH, "Prefix SHA-256 mismatch; partial discarded.")
                return
            }

            val cancelHandle = TransferCancelHandle().apply { attachSocket(socket) }
            if (!ctx.cancelRegistry.tryRegister(key, cancelHandle)) {
                sendResumeReject(output, streamId, nextMsgId(msgId), req.transferId, req.fileIndex, FerrashErrorCode.DUPLICATE_TRANSFER, "Duplicate active transfer.")
                return
            }

            try {
                val entryV2 = FileEntryV2(
                    index = verified.fileEntry.fileIndex,
                    name = verified.fileEntry.name,
                    sizeBytes = verified.fileEntry.expectedSize,
                    relativePath = verified.fileEntry.relativePath
                )
                val totalBytes = verified.record.files.sumOf { it.expectedSize }
                val totalFiles = verified.record.files.size
                val alreadyCompletedBytes = verified.record.files.filter { it.completed }.sumOf { it.expectedSize }
                val tracker = SpeedTracker()
                val overallReceived = AtomicLong(alreadyCompletedBytes + verified.resumeOffset)

                val outcome = receiveSingleV2File(
                    socket = socket,
                    input = input,
                    output = output,
                    streamId = streamId,
                    transferId = req.transferId,
                    peerName = peerHello.deviceName,
                    totalBytes = totalBytes,
                    totalFiles = totalFiles,
                    entry = entryV2,
                    storage = ctx.storageProvider(),
                    conflictResolution = verified.record.conflictResolution,
                    resumePartFile = File(verified.fileEntry.tempPartPath),
                    startOffset = verified.resumeOffset,
                    initialHasher = verified.prefixHasher,
                    negotiatedChunk = negotiatedChunk,
                    chunkBuf = chunkBuf,
                    cancelHandle = cancelHandle,
                    tracker = tracker,
                    overallReceived = overallReceived,
                    msgId = msgId,
                    lastPeerMsgId = lastPeerMsgId,
                    onEvent = ctx.onTransferEvent
                )

                when (outcome) {
                    is ReceiveFileOutcome.Committed -> {
                        val updated = ctx.resumeStore.markFileCompleted(key, req.fileIndex, outcome.savedLabel, outcome.sha256)
                        if (updated != null) {
                            val allDone = updated.files.all { it.completed }
                            val hashes = updated.files.mapNotNull { f -> f.fileSha256?.let { f.fileIndex to it } }
                            val transferSha = FerrashProtocolV2.computeTransferSha256(hashes)
                            val complete = V2FrameBody.ResumeComplete(
                                transferId = req.transferId,
                                verifiedFiles = hashes.size,
                                transferSha256 = transferSha,
                                ok = true
                            )
                            runCatching {
                                FerrashProtocolV2.writeJsonFrame(
                                    output,
                                    MsgTypeV2.RESUME_COMPLETE,
                                    if (allDone) ProtocolV2Constants.FLAG_END_STREAM else 0,
                                    streamId,
                                    nextMsgId(msgId),
                                    complete
                                )
                            }
                            if (allDone) {
                                val labels = updated.files.mapNotNull { it.savedLabel }
                                ctx.resumeStore.discardSession(key, deletePartFiles = false)
                                ctx.onTransferEvent(
                                    TransferEvent.Completed(
                                        transferId = req.transferId,
                                        direction = TransferDirection.RECEIVED,
                                        peerName = peerHello.deviceName,
                                        summaryName = summarizeFileNames(updated.files.map { it.name }),
                                        totalBytes = totalBytes,
                                        savedLabels = labels
                                    )
                                )
                            }
                        }
                    }
                    is ReceiveFileOutcome.Cancelled -> {
                        if (outcome.keepPartial) {
                            emitInterrupted(
                                ctx.onTransferEvent,
                                req.transferId,
                                TransferDirection.RECEIVED,
                                peerHello.deviceName,
                                summarizeFileNames(verified.record.files.map { it.name }),
                                overallReceived.get(),
                                totalBytes,
                                canResume = false,
                                error = outcome.reason,
                                isPaused = true
                            )
                        } else {
                            ctx.resumeStore.discardSession(key, deletePartFiles = true)
                            emitCancelled(ctx.onTransferEvent, req.transferId, TransferDirection.RECEIVED, peerHello.deviceName, entryV2.name, totalBytes, outcome.reason)
                        }
                    }
                    is ReceiveFileOutcome.Interrupted -> {
                        emitInterrupted(
                            ctx.onTransferEvent,
                            req.transferId,
                            TransferDirection.RECEIVED,
                            peerHello.deviceName,
                            summarizeFileNames(verified.record.files.map { it.name }),
                            overallReceived.get(),
                            totalBytes,
                            canResume = true,
                            error = outcome.message
                        )
                    }
                    is ReceiveFileOutcome.FatalFailed -> {
                        ctx.resumeStore.discardSession(key, deletePartFiles = true)
                        emitFailed(ctx.onTransferEvent, req.transferId, TransferDirection.RECEIVED, peerHello.deviceName, entryV2.name, totalBytes, outcome.message)
                    }
                }
            } finally {
                ctx.cancelRegistry.remove(key)
            }
            }
        }
        }
    }

    private sealed class ReceiveFileOutcome {
        data class Committed(val savedLabel: String, val sha256: String) : ReceiveFileOutcome()
        data class Cancelled(val reason: String, val keepPartial: Boolean) : ReceiveFileOutcome()
        data class Interrupted(val message: String) : ReceiveFileOutcome()
        data class FatalFailed(val message: String) : ReceiveFileOutcome()
    }

    private fun receiveSingleV2File(
        socket: SSLSocket,
        input: DataInputStream,
        output: BufferedOutputStream,
        streamId: Long,
        transferId: String,
        peerName: String,
        totalBytes: Long,
        totalFiles: Int,
        entry: FileEntryV2,
        storage: TransferDestinationStorage,
        conflictResolution: ConflictResolution,
        resumePartFile: File?,
        startOffset: Long,
        initialHasher: MessageDigest,
        negotiatedChunk: Int,
        chunkBuf: ByteArray,
        cancelHandle: TransferCancelHandle,
        tracker: SpeedTracker,
        overallReceived: AtomicLong,
        msgId: AtomicLong,
        lastPeerMsgId: AtomicLong,
        onEvent: (TransferEvent) -> Unit
    ): ReceiveFileOutcome {
        if (cancelHandle.cancelled.get()) {
            sendV2Cancel(output, streamId, nextMsgId(msgId), transferId, keepPartial = false, reason = "Cancelled by receiver.")
            return ReceiveFileOutcome.Cancelled("Transfer dibatalkan oleh penerima.", keepPartial = false)
        }

        socket.soTimeout = STREAM_IO_TIMEOUT_MS
        val startFrame = try {
            FerrashProtocolV2.readFrameInto(input, chunkBuf, negotiatedChunk)
        } catch (e: FerrashProtocolV2Exception) {
            sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Protocol error")
            return ReceiveFileOutcome.FatalFailed(e.message ?: "Protocol error")
        } catch (e: Exception) {
            return if (cancelHandle.cancelled.get()) {
                ReceiveFileOutcome.Cancelled("Transfer dibatalkan.", keepPartial = false)
            } else {
                ReceiveFileOutcome.Interrupted("Koneksi terputus sebelum FILE_START: ${e.message}")
            }
        }
        try {
            checkMonotonicPeerMsgId(lastPeerMsgId, startFrame.header.msgId)
        } catch (e: FerrashProtocolV2Exception) {
            sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Non-monotonic msg_id")
            return ReceiveFileOutcome.FatalFailed(e.message ?: "Non-monotonic msg_id")
        }

        val fs = when (val b = startFrame.body) {
            is V2FrameBody.FileStart -> b
            is V2FrameBody.TransferCancel -> {
                return ReceiveFileOutcome.Cancelled(b.reason, keepPartial = b.keepPartialForResume)
            }
            else -> {
                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.UNEXPECTED_MESSAGE, "Expected FILE_START")
                return ReceiveFileOutcome.FatalFailed("Expected FILE_START.")
            }
        }

        if (fs.transferId != transferId || fs.fileIndex != entry.index || fs.startOffset != startOffset || fs.sizeBytes != entry.sizeBytes) {
            sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "FILE_START metadata mismatch.")
            return ReceiveFileOutcome.FatalFailed("FILE_START metadata mismatch.")
        }

        // Choose direct MediaStore streaming when non-resumable and platform supports it (V1-09),
        // else write to persistent `.part` file (preserving partial data across interrupts for resume).
        val directTarget: DirectMediaStoreHandle? = if (resumePartFile == null && startOffset == 0L) {
            runCatching { storage.openDirectTargetIfSupported(entry.name, entry.relativePath, conflictResolution) }.getOrNull()
        } else {
            null
        }
        val partHandle: TempPartHandle? = if (directTarget == null) {
            if (resumePartFile != null) {
                resumePartFile.parentFile?.mkdirs()
                TempPartHandle(resumePartFile, keepOnAbort = true)
            } else {
                storage.createTempPart()
            }
        } else {
            null
        }

        val (initSpeed, initEta) = tracker.metrics(overallReceived.get(), totalBytes)
        onEvent(
            TransferEvent.Progress(
                TransferProgressUpdate(
                    transferId = transferId,
                    direction = TransferDirection.RECEIVED,
                    peerName = peerName,
                    currentFileName = entry.name,
                    currentFileIndex = entry.index + 1,
                    totalFiles = totalFiles,
                    transferredBytes = overallReceived.get(),
                    totalBytes = totalBytes,
                    speedMbPerSec = initSpeed,
                    etaSeconds = initEta,
                    status = TransferStatus.TRANSFERRING,
                    detailMessage = "Menerima file ${entry.index + 1} dari $totalFiles..."
                )
            )
        )

        var fileReceived = startOffset
        var uncreditedBytes = 0
        var expectedSha256 = ""
        val sha = initialHasher
        // Progress-based watchdog preventing slow-drip pinning and infinite Ping loops (F9).
        var progressWindowStartMs = System.currentTimeMillis()
        var bytesInWindow = 0L
        var consecutiveNonData = 0

        try {
            val outStream = directTarget?.openOutputStream()
                ?: partHandle!!.openOutputStream(append = startOffset > 0L)

            outStream.use { fileOut ->
                loop@ while (true) {
                    if (cancelHandle.cancelled.get()) {
                        sendV2Cancel(output, streamId, nextMsgId(msgId), transferId, keepPartial = false, reason = "Cancelled by receiver.")
                        directTarget?.abort()
                        partHandle?.forceDelete()
                        return ReceiveFileOutcome.Cancelled("Transfer dibatalkan oleh penerima.", keepPartial = false)
                    }

                    val nowMs = System.currentTimeMillis()
                    if (fileReceived < entry.sizeBytes) {
                        val remWindowMs = (progressWindowStartMs + TRANSFER_PROGRESS_WINDOW_MS) - nowMs
                        if (remWindowMs <= 0L && bytesInWindow < MIN_PROGRESS_BYTES_PER_WINDOW) {
                            fileOut.flush()
                            directTarget?.abort()
                            partHandle?.abort()
                            sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.TRANSFER_INTERRUPTED, "Transfer stalled below minimum progress rate.")
                            return ReceiveFileOutcome.Interrupted("Transfer stalled below minimum progress rate.")
                        }
                        socket.soTimeout = remWindowMs.coerceIn(1L, STREAM_IO_TIMEOUT_MS.toLong()).toInt()
                    } else {
                        socket.soTimeout = STREAM_IO_TIMEOUT_MS
                    }

                    val frame = try {
                        FerrashProtocolV2.readFrameInto(input, chunkBuf, negotiatedChunk)
                    } catch (e: FerrashProtocolV2Exception) {
                        sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Malformed chunk")
                        directTarget?.abort()
                        partHandle?.forceDelete()
                        return ReceiveFileOutcome.FatalFailed(e.message ?: "Malformed chunk")
                    } catch (e: Exception) {
                        fileOut.flush()
                        directTarget?.abort()
                        return if (cancelHandle.cancelled.get()) {
                            partHandle?.forceDelete()
                            ReceiveFileOutcome.Cancelled("Transfer dibatalkan.", keepPartial = false)
                        } else {
                            // Keep partHandle on disk if keepOnAbort == true for v2 resume!
                            partHandle?.abort()
                            ReceiveFileOutcome.Interrupted("Koneksi terputus saat menerima '${entry.name}': ${e.message}")
                        }
                    }

                    try {
                        checkMonotonicPeerMsgId(lastPeerMsgId, frame.header.msgId)
                    } catch (e: FerrashProtocolV2Exception) {
                        fileOut.flush()
                        sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Non-monotonic msg_id")
                        directTarget?.abort()
                        partHandle?.forceDelete()
                        return ReceiveFileOutcome.FatalFailed(e.message ?: "Non-monotonic msg_id")
                    }

                    when (val b = frame.body) {
                        is V2FrameBody.FileChunk -> {
                            consecutiveNonData = 0
                            if (b.fileIndex != entry.index || b.byteOffset != fileReceived) {
                                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Chunk file_index/byte_offset mismatch.")
                                directTarget?.abort()
                                partHandle?.forceDelete()
                                return ReceiveFileOutcome.FatalFailed("Chunk offset mismatch.")
                            }
                            if (fileReceived + b.dataLen > entry.sizeBytes) {
                                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Chunk exceeds declared file size.")
                                directTarget?.abort()
                                partHandle?.forceDelete()
                                return ReceiveFileOutcome.FatalFailed("Chunk exceeds declared size.")
                            }
                            sha.update(chunkBuf, 0, b.dataLen)
                            fileOut.write(chunkBuf, 0, b.dataLen)
                            fileReceived += b.dataLen
                            uncreditedBytes += b.dataLen
                            bytesInWindow += b.dataLen
                            if (bytesInWindow >= MIN_PROGRESS_BYTES_PER_WINDOW) {
                                progressWindowStartMs = System.currentTimeMillis()
                                bytesInWindow = 0L
                            }
                            val overall = overallReceived.addAndGet(b.dataLen.toLong())

                            if (uncreditedBytes >= WINDOW_REPLENISH_THRESHOLD) {
                                val grant = uncreditedBytes.coerceAtMost(ProtocolV2Constants.MAX_CREDIT_WINDOW)
                                FerrashProtocolV2.writeWindowUpdate(output, streamId, nextMsgId(msgId), grant)
                                uncreditedBytes -= grant
                            }

                            if (tracker.shouldEmit()) {
                                val (speed, eta) = tracker.metrics(overall, totalBytes)
                                onEvent(
                                    TransferEvent.Progress(
                                        TransferProgressUpdate(
                                            transferId = transferId,
                                            direction = TransferDirection.RECEIVED,
                                            peerName = peerName,
                                            currentFileName = entry.name,
                                            currentFileIndex = entry.index + 1,
                                            totalFiles = totalFiles,
                                            transferredBytes = overall,
                                            totalBytes = totalBytes,
                                            speedMbPerSec = speed,
                                            etaSeconds = eta,
                                            status = TransferStatus.TRANSFERRING,
                                            detailMessage = "Menerima file ${entry.index + 1} dari $totalFiles..."
                                        )
                                    )
                                )
                            }
                        }
                        is V2FrameBody.FileDone -> {
                            if (b.transferId != transferId || b.fileIndex != entry.index || b.bytesSent != entry.sizeBytes) {
                                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "FILE_DONE metadata mismatch.")
                                directTarget?.abort()
                                partHandle?.forceDelete()
                                return ReceiveFileOutcome.FatalFailed("FILE_DONE mismatch.")
                            }
                            expectedSha256 = b.sha256
                            break@loop
                        }
                        is V2FrameBody.TransferCancel -> {
                            fileOut.flush()
                            directTarget?.abort()
                            if (!b.keepPartialForResume) partHandle?.forceDelete()
                            return ReceiveFileOutcome.Cancelled(b.reason, keepPartial = b.keepPartialForResume)
                        }
                        is V2FrameBody.Ping -> {
                            consecutiveNonData++
                            if (consecutiveNonData > MAX_CONSECUTIVE_NON_DATA_FRAMES ||
                                (System.currentTimeMillis() - progressWindowStartMs >= TRANSFER_PROGRESS_WINDOW_MS &&
                                    bytesInWindow < MIN_PROGRESS_BYTES_PER_WINDOW &&
                                    fileReceived < entry.sizeBytes)
                            ) {
                                fileOut.flush()
                                directTarget?.abort()
                                partHandle?.abort()
                                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.TRANSFER_INTERRUPTED, "Too many non-data frames without transfer progress.")
                                return ReceiveFileOutcome.Interrupted("Too many non-data frames without transfer progress.")
                            }
                            writePong(output, nextMsgId(msgId), b.data)
                        }
                        else -> {
                            sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.UNEXPECTED_MESSAGE, "Unexpected frame while receiving file.")
                            directTarget?.abort()
                            partHandle?.forceDelete()
                            return ReceiveFileOutcome.FatalFailed("Unexpected frame while receiving file.")
                        }
                    }
                }
                fileOut.flush()
            }

            // Replenish any remaining credit before verifying
            if (uncreditedBytes > 0) {
                runCatching {
                    FerrashProtocolV2.writeWindowUpdate(
                        output, streamId, nextMsgId(msgId),
                        uncreditedBytes.coerceAtMost(ProtocolV2Constants.MAX_CREDIT_WINDOW)
                    )
                }
            }

            val (vSpeed, _) = tracker.metrics(overallReceived.get(), totalBytes)
            onEvent(
                TransferEvent.Progress(
                    TransferProgressUpdate(
                        transferId = transferId,
                        direction = TransferDirection.RECEIVED,
                        peerName = peerName,
                        currentFileName = entry.name,
                        currentFileIndex = entry.index + 1,
                        totalFiles = totalFiles,
                        transferredBytes = overallReceived.get(),
                        totalBytes = totalBytes,
                        speedMbPerSec = vSpeed,
                        etaSeconds = 0L,
                        status = TransferStatus.VERIFYING,
                        detailMessage = "Memverifikasi SHA-256..."
                    )
                )
            )

            val actualSha256 = digestToHexLower(sha.digest())
            if (fileReceived != entry.sizeBytes || !actualSha256.equals(expectedSha256, ignoreCase = true)) {
                val reason = "Integrity verification failed for '${entry.name}'."
                directTarget?.abort()
                partHandle?.forceDelete()
                runCatching {
                    FerrashProtocolV2.writeJsonFrame(
                        output, MsgTypeV2.FILE_VERIFIED, 0, streamId, nextMsgId(msgId),
                        V2FrameBody.FileVerified(transferId, entry.index, ok = false, errorCode = FerrashErrorCode.INTEGRITY_MISMATCH.code, message = reason)
                    )
                }
                return ReceiveFileOutcome.FatalFailed(reason)
            }

            val savedLabel = try {
                directTarget?.publish()
                    ?: storage.commitTempFile(partHandle!!, entry.name, conflictResolution, entry.relativePath)
            } catch (e: Exception) {
                directTarget?.abort()
                partHandle?.forceDelete()
                val errCode = (e as? FerrashProtocolV2Exception)?.errorCode ?: FerrashErrorCode.STORAGE_IO_ERROR
                runCatching {
                    FerrashProtocolV2.writeJsonFrame(
                        output, MsgTypeV2.FILE_VERIFIED, 0, streamId, nextMsgId(msgId),
                        V2FrameBody.FileVerified(transferId, entry.index, ok = false, errorCode = errCode.code, message = e.message)
                    )
                }
                return ReceiveFileOutcome.FatalFailed(e.message ?: "Storage commit error")
            }

            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.FILE_VERIFIED, 0, streamId, nextMsgId(msgId),
                V2FrameBody.FileVerified(transferId, entry.index, ok = true)
            )
            return ReceiveFileOutcome.Committed(savedLabel, actualSha256)
        } catch (e: Exception) {
            directTarget?.abort()
            partHandle?.abort()
            return ReceiveFileOutcome.Interrupted("I/O error receiving '${entry.name}': ${e.message}")
        }
    }

    /**
     * Sends files using Ferrash Protocol v2. Returns `errorCode = UNSUPPORTED_VERSION` without emitting
     * failure events if the remote peer did not negotiate ALPN `ferrash/2`, allowing seamless fallback to v1.
     */
    suspend fun runV2SendTransfer(
        req: SendTransferRequest,
        cancelHandle: TransferCancelHandle,
        preferredChunkBytes: Int = ProtocolV2Constants.PREFERRED_CHUNK_BYTES,
        outboundStore: OutboundResumeStore? = null,
        targetDeviceId: String? = null,
        candidateIps: List<String> = listOf(req.targetHost),
        sourceDescriptors: List<PersistedOutboundFile> = emptyList(),
        onEvent: (TransferEvent) -> Unit
    ): V2SendOutcome = withContext(Dispatchers.IO) {
        val summaryName = summarizeFileNames(req.files.map { it.name })
        if (req.files.isEmpty()) {
            emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, 0L, "Tidak ada file yang dipilih.")
            return@withContext V2SendOutcome(V2TransferState.FAILED, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = FerrashErrorCode.MALFORMED_FRAME, errorMessage = "No files")
        }

        val entries = ArrayList<FileEntryV2>(req.files.size)
        val pairs = ArrayList<Pair<TransferFileSource, FileEntryV2>>(req.files.size)
        var totalBytes = 0L
        for ((idx, src) in req.files.withIndex()) {
            val entry = FileEntryV2(idx, src.name, src.sizeBytes, src.relativePath)
            try {
                FerrashProtocolV2.validateFileEntry(entry)
            } catch (e: FerrashProtocolV2Exception) {
                emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, e.message ?: "Invalid file name")
                return@withContext V2SendOutcome(V2TransferState.FAILED, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = e.errorCode, errorMessage = e.message)
            }
            totalBytes += entry.sizeBytes
            entries.add(entry)
            pairs.add(src to entry)
        }

        val manifestSha256 = FerrashProtocolV2.computeManifestSha256(entries)
        val (inlineFiles, pages) = try {
            FerrashProtocolV2.paginateManifest(req.transferId, entries)
        } catch (e: FerrashProtocolV2Exception) {
            emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, e.message ?: "Manifest too large")
            return@withContext V2SendOutcome(V2TransferState.FAILED, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = e.errorCode, errorMessage = e.message)
        }

        val sm = TransferStateMachine(V2TransferState.CONNECTING)
        onEvent(
            TransferEvent.Progress(
                TransferProgressUpdate(
                    transferId = req.transferId,
                    direction = TransferDirection.SENT,
                    peerName = req.targetName,
                    currentFileName = summaryName,
                    currentFileIndex = 0,
                    totalFiles = entries.size,
                    transferredBytes = 0L,
                    totalBytes = totalBytes,
                    speedMbPerSec = 0f,
                    etaSeconds = null,
                    status = TransferStatus.CONNECTING,
                    detailMessage = "Menghubungkan ke ${req.targetName}..."
                )
            )
        )

        if (cancelHandle.cancelled.get()) {
            sm.cancel()
            emitCancelled(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, "Dibatalkan sebelum terhubung.")
            return@withContext V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
        }

        val tlsConn = try {
            FerrashTls.connectTls(
                host = req.targetHost,
                port = req.targetPort,
                connectTimeoutMs = FerrashConnection.CONNECT_TIMEOUT_MS,
                handshakeTimeoutMs = FerrashConnection.HANDSHAKE_TIMEOUT_MS,
                expectedFingerprint = req.expectedFingerprint,
                clientIdentity = req.clientIdentity,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V2, ProtocolV2Constants.ALPN_V1)
            )
        } catch (e: Exception) {
            val code = classifyTlsException(e)
            if (cancelHandle.cancelled.get()) {
                sm.cancel()
                emitCancelled(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, "Transfer dibatalkan.")
            } else {
                sm.transition(V2TransferState.FAILED)
                emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, e.message ?: "Connection failed")
            }
            return@withContext V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = code, errorMessage = e.message)
        }

        val socket = tlsConn.socket
        if (tlsConn.negotiatedAlpn != ProtocolV2Constants.ALPN_V2) {
            FerrashTls.closeGracefully(socket)
            return@withContext V2SendOutcome(
                finalState = V2TransferState.FAILED,
                transferId = req.transferId,
                negotiatedChunkBytes = ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                errorCode = FerrashErrorCode.UNSUPPORTED_VERSION,
                errorMessage = "Remote peer did not negotiate ALPN ferrash/2."
            )
        }

        cancelHandle.attachSocket(socket)
        sm.transition(V2TransferState.AUTHENTICATING)
        val msgId = AtomicLong(1L)
        val readBuf = ByteArray(ProtocolV2Constants.MAX_CHUNK_BYTES)

        try {
            val input = DataInputStream(BufferedInputStream(socket.inputStream, STREAM_BUFFER_SIZE))
            val output = BufferedOutputStream(socket.outputStream, STREAM_BUFFER_SIZE)

            // 1. SESSION_HELLO -> SESSION_ACK
            socket.soTimeout = FerrashConnection.HANDSHAKE_TIMEOUT_MS
            val hello = V2FrameBody.SessionHello(
                protocolMinor = ProtocolV2Constants.PROTOCOL_V2_MINOR,
                deviceId = req.local.deviceId,
                deviceName = req.local.deviceName,
                deviceType = req.local.deviceType,
                listenPort = req.local.listenPort,
                clientNonce = FerrashTls.generateCsprngHex256(),
                minChunkBytes = ProtocolV2Constants.MIN_CHUNK_BYTES,
                preferredChunkBytes = preferredChunkBytes.coerceIn(ProtocolV2Constants.MIN_CHUNK_BYTES, ProtocolV2Constants.MAX_CHUNK_BYTES),
                maxChunkBytes = ProtocolV2Constants.MAX_CHUNK_BYTES
            )
            val helloMsgId = nextMsgId(msgId)
            val lastServerMsgId = AtomicLong(0L)
            FerrashProtocolV2.writeJsonFrame(output, MsgTypeV2.SESSION_HELLO, 0, 0L, helloMsgId, hello)
            val ackFrame = FerrashProtocolV2.readFrameInto(input, readBuf, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            try {
                checkMonotonicPeerMsgId(lastServerMsgId, ackFrame.header.msgId)
            } catch (e: FerrashProtocolV2Exception) {
                sm.transition(V2TransferState.FAILED)
                emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, e.message ?: "Non-monotonic server msg_id")
                return@withContext V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = e.errorCode, errorMessage = e.message)
            }
            val negotiatedChunk = when (val b = ackFrame.body) {
                is V2FrameBody.SessionAck -> {
                    if (b.inReplyTo != helloMsgId) {
                        sm.transition(V2TransferState.FAILED)
                        emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, "SESSION_ACK in_reply_to mismatch.")
                        return@withContext V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = FerrashErrorCode.UNEXPECTED_MESSAGE, errorMessage = "SESSION_ACK in_reply_to mismatch")
                    }
                    if (!b.accepted) {
                        val code = FerrashErrorCode.fromCode(b.errorCode ?: 0) ?: FerrashErrorCode.AUTH_FAILED
                        sm.transition(V2TransferState.REJECTED)
                        emitCancelled(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, b.reason ?: "Session rejected.")
                        return@withContext V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = code, errorMessage = b.reason)
                    }
                    b.negotiatedChunkBytes
                }
                is V2FrameBody.Error -> {
                    val code = FerrashErrorCode.fromCode(b.errorCode) ?: FerrashErrorCode.UNEXPECTED_MESSAGE
                    sm.transition(V2TransferState.FAILED)
                    emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, b.message)
                    return@withContext V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = code, errorMessage = b.message)
                }
                else -> {
                    sm.transition(V2TransferState.FAILED)
                    emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, "Expected SESSION_ACK")
                    return@withContext V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = FerrashErrorCode.UNEXPECTED_MESSAGE, errorMessage = "Expected SESSION_ACK")
                }
            }

            // 2. TRANSFER_OFFER + paginated MANIFEST_PAGEs
            val streamId = 1L
            sm.transition(V2TransferState.OFFER_SENT)
            socket.soTimeout = STREAM_IO_TIMEOUT_MS
            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.TRANSFER_OFFER, 0, streamId, nextMsgId(msgId),
                V2FrameBody.TransferOffer(
                    transferId = req.transferId,
                    totalFiles = entries.size,
                    totalBytes = totalBytes,
                    hashAlg = "sha256",
                    manifestSha256 = manifestSha256,
                    manifestPages = pages.size,
                    files = inlineFiles
                )
            )
            for (page in pages) {
                FerrashProtocolV2.writeJsonFrame(output, MsgTypeV2.MANIFEST_PAGE, 0, streamId, nextMsgId(msgId), page)
            }

            sm.transition(V2TransferState.WAITING_FOR_APPROVAL)
            onEvent(
                TransferEvent.Progress(
                    TransferProgressUpdate(
                        transferId = req.transferId,
                        direction = TransferDirection.SENT,
                        peerName = req.targetName,
                        currentFileName = summaryName,
                        currentFileIndex = 0,
                        totalFiles = entries.size,
                        transferredBytes = 0L,
                        totalBytes = totalBytes,
                        speedMbPerSec = 0f,
                        etaSeconds = null,
                        status = TransferStatus.WAITING,
                        detailMessage = "Menunggu persetujuan dari ${req.targetName}..."
                    )
                )
            )

            // 3. Await TRANSFER_DECISION
            socket.soTimeout = APPROVAL_WAIT_TIMEOUT_MS.toInt()
            val decisionFrame = try {
                FerrashProtocolV2.readFrameInto(input, readBuf, negotiatedChunk)
            } catch (_: SocketTimeoutException) {
                sm.transition(V2TransferState.EXPIRED)
                emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, "Penerima tidak merespons tepat waktu.")
                return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk, errorCode = FerrashErrorCode.APPROVAL_TIMEOUT, errorMessage = "Approval timed out")
            }
            try {
                checkMonotonicPeerMsgId(lastServerMsgId, decisionFrame.header.msgId)
            } catch (e: FerrashProtocolV2Exception) {
                sm.transition(V2TransferState.FAILED)
                emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, e.message ?: "Non-monotonic server msg_id")
                return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk, errorCode = e.errorCode, errorMessage = e.message)
            }

            val decision = when (val b = decisionFrame.body) {
                is V2FrameBody.TransferDecision -> b
                is V2FrameBody.Error -> {
                    val code = FerrashErrorCode.fromCode(b.errorCode) ?: FerrashErrorCode.MALFORMED_FRAME
                    sm.transition(V2TransferState.FAILED)
                    emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, b.message)
                    return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk, errorCode = code, errorMessage = b.message)
                }
                else -> {
                    sm.transition(V2TransferState.FAILED)
                    emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, "Expected TRANSFER_DECISION")
                    return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk, errorCode = FerrashErrorCode.UNEXPECTED_MESSAGE, errorMessage = "Expected TRANSFER_DECISION")
                }
            }

            if (!decision.accepted) {
                val code = FerrashErrorCode.fromCode(decision.errorCode ?: 0) ?: FerrashErrorCode.RECEIVER_REJECTED
                val reason = decision.reason ?: "Transfer ditolak oleh ${req.targetName}."
                sm.transition(V2TransferState.REJECTED)
                emitCancelled(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, reason)
                return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk, errorCode = code, errorMessage = reason)
            }

            val resumeHandle = decision.resumeToken?.let { tok ->
                ClientResumeHandleV2(
                    transferId = req.transferId,
                    resumeToken = tok,
                    manifestSha256 = manifestSha256,
                    targetHost = req.targetHost,
                    targetPort = req.targetPort,
                    targetName = req.targetName,
                    expectedFingerprint = req.expectedFingerprint,
                    files = pairs
                )
            }
            if (outboundStore != null && decision.resumeToken != null && sourceDescriptors.size == pairs.size) {
                val now = ResumeStore.currentUnixSeconds()
                outboundStore.upsert(
                    PersistedOutboundResume(
                        transferId = req.transferId,
                        resumeToken = decision.resumeToken,
                        manifestSha256 = manifestSha256,
                        targetDeviceId = targetDeviceId,
                        targetHost = req.targetHost,
                        candidateIps = candidateIps.ifEmpty { listOf(req.targetHost) },
                        targetPort = req.targetPort,
                        targetName = req.targetName,
                        expectedFingerprint = req.expectedFingerprint,
                        files = sourceDescriptors,
                        transferredBytes = 0L,
                        totalBytes = totalBytes,
                        status = OutboundResumeStatus.TRANSFERRING,
                        createdAtUnix = now,
                        updatedAtUnix = now,
                        expiresAtUnix = decision.resumeExpiresUnix ?: (now + ResumeStore.DEFAULT_RESUME_TTL_SECONDS)
                    )
                )
            }

            // 4. Stream files with credit-based flow control + single reusable coalesced buffer
            sm.transition(V2TransferState.ACCEPTED)
            sm.transition(V2TransferState.TRANSFERRING)
            val creditRemaining = AtomicInteger(decision.initialWindowBytes)
            val coalescedBuf = ByteArray(ProtocolV2Constants.FRAME_HEADER_LEN + ProtocolV2Constants.CHUNK_SUBHEADER_LEN + negotiatedChunk)
            val tracker = SpeedTracker()
            val overallSent = AtomicLong(0L)
            val fileHashes = ArrayList<Pair<Int, String>>(pairs.size)

            for ((src, entry) in pairs) {
                val sendRes = sendSingleV2File(
                    socket = socket,
                    input = input,
                    output = output,
                    streamId = streamId,
                    transferId = req.transferId,
                    targetName = req.targetName,
                    totalBytes = totalBytes,
                    totalFiles = pairs.size,
                    source = src,
                    entry = entry,
                    startOffset = 0L,
                    preOpenedStream = null,
                    initialHasher = MessageDigest.getInstance("SHA-256"),
                    negotiatedChunk = negotiatedChunk,
                    creditRemaining = creditRemaining,
                    coalescedBuf = coalescedBuf,
                    readBuf = readBuf,
                    cancelHandle = cancelHandle,
                    tracker = tracker,
                    overallSent = overallSent,
                    msgId = msgId,
                    lastServerMsgId = lastServerMsgId,
                    onEvent = onEvent
                )
                when (sendRes) {
                    is SendFileOutcome.Verified -> {
                        fileHashes.add(entry.index to sendRes.sha256)
                        outboundStore?.updateState(
                            transferId = req.transferId,
                            transferredBytes = overallSent.get(),
                            completedFileIndex = entry.index,
                            status = OutboundResumeStatus.TRANSFERRING,
                            lastError = null
                        )
                    }
                    is SendFileOutcome.Paused -> {
                        sm.transition(V2TransferState.INTERRUPTED)
                        outboundStore?.updateState(
                            transferId = req.transferId,
                            transferredBytes = overallSent.get(),
                            completedFileIndex = null,
                            status = OutboundResumeStatus.PAUSED,
                            lastError = null
                        )
                        emitInterrupted(
                            onEvent,
                            req.transferId,
                            TransferDirection.SENT,
                            req.targetName,
                            summaryName,
                            overallSent.get(),
                            totalBytes,
                            canResume = resumeHandle != null,
                            error = "",
                            isPaused = true
                        )
                        return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk, resumeHandle = resumeHandle)
                    }
                    is SendFileOutcome.Cancelled -> {
                        sm.cancel()
                        outboundStore?.remove(req.transferId)
                        emitCancelled(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, sendRes.reason)
                        return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk)
                    }
                    is SendFileOutcome.Interrupted -> {
                        sm.transition(V2TransferState.INTERRUPTED)
                        outboundStore?.updateState(
                            transferId = req.transferId,
                            transferredBytes = overallSent.get(),
                            completedFileIndex = null,
                            status = OutboundResumeStatus.INTERRUPTED,
                            lastError = sendRes.message
                        )
                        emitInterrupted(
                            onEvent,
                            req.transferId,
                            TransferDirection.SENT,
                            req.targetName,
                            summaryName,
                            overallSent.get(),
                            totalBytes,
                            canResume = resumeHandle != null,
                            error = sendRes.message
                        )
                        return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk, resumeHandle = resumeHandle, errorCode = sendRes.code, errorMessage = sendRes.message)
                    }
                    is SendFileOutcome.Failed -> {
                        sm.transition(V2TransferState.FAILED)
                        outboundStore?.remove(req.transferId)
                        emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, sendRes.message)
                        return@withContext V2SendOutcome(sm.state, req.transferId, negotiatedChunk, errorCode = sendRes.code, errorMessage = sendRes.message)
                    }
                }
            }

            // 5. TRANSFER_COMPLETE -> TRANSFER_COMPLETE_ACK
            socket.soTimeout = STREAM_IO_TIMEOUT_MS
            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.TRANSFER_COMPLETE, ProtocolV2Constants.FLAG_END_STREAM, streamId, nextMsgId(msgId),
                V2FrameBody.TransferComplete(
                    transferId = req.transferId,
                    filesSent = pairs.size,
                    transferSha256 = FerrashProtocolV2.computeTransferSha256(fileHashes)
                )
            )
            val ackComplete = runCatching { FerrashProtocolV2.readFrameInto(input, readBuf, negotiatedChunk) }.getOrNull()
            val ackMonotonic = ackComplete != null &&
                runCatching { checkMonotonicPeerMsgId(lastServerMsgId, ackComplete.header.msgId) }.isSuccess
            val ackOk = ackMonotonic && (ackComplete?.body as? V2FrameBody.TransferCompleteAck)?.ok == true
            if (ackOk) {
                sm.transition(V2TransferState.VERIFYING)
                sm.transition(V2TransferState.COMMITTING)
                sm.transition(V2TransferState.COMPLETED)
                outboundStore?.remove(req.transferId)
                onEvent(
                    TransferEvent.Completed(
                        transferId = req.transferId,
                        direction = TransferDirection.SENT,
                        peerName = req.targetName,
                        summaryName = summaryName,
                        totalBytes = totalBytes,
                        savedLabels = emptyList()
                    )
                )
                V2SendOutcome(sm.state, req.transferId, negotiatedChunk)
            } else {
                sm.transition(V2TransferState.FAILED)
                outboundStore?.remove(req.transferId)
                emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, "Receiver did not confirm transfer completion.")
                V2SendOutcome(sm.state, req.transferId, negotiatedChunk, errorCode = FerrashErrorCode.INTEGRITY_MISMATCH, errorMessage = "TransferCompleteAck failed")
            }
        } catch (e: Exception) {
            if (cancelHandle.cancelled.get()) {
                sm.cancel()
                outboundStore?.remove(req.transferId)
                emitCancelled(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, "Transfer dibatalkan oleh pengirim.")
                V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            } else {
                sm.transition(V2TransferState.INTERRUPTED)
                val persisted = outboundStore?.get(req.transferId)
                outboundStore?.updateState(
                    transferId = req.transferId,
                    transferredBytes = persisted?.transferredBytes ?: 0L,
                    completedFileIndex = null,
                    status = OutboundResumeStatus.INTERRUPTED,
                    lastError = e.message ?: "I/O error"
                )
                if (persisted != null) {
                    emitInterrupted(
                        onEvent,
                        req.transferId,
                        TransferDirection.SENT,
                        req.targetName,
                        summaryName,
                        persisted.transferredBytes,
                        totalBytes,
                        canResume = true,
                        error = e.message ?: "Connection interrupted"
                    )
                } else {
                    emitFailed(onEvent, req.transferId, TransferDirection.SENT, req.targetName, summaryName, totalBytes, e.message ?: "I/O error")
                }
                V2SendOutcome(sm.state, req.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = FerrashErrorCode.TRANSFER_INTERRUPTED, errorMessage = e.message)
            }
        } finally {
            FerrashTls.closeGracefully(socket)
        }
    }

    /**
     * Resumes a single interrupted file over a fresh authenticated TLS 1.3 mTLS v2 connection,
     * executing the full 5-message resume protocol (`RESUME_REQUEST` .. `RESUME_COMPLETE`).
     */
    suspend fun runV2ResumeFile(
        handle: ClientResumeHandleV2,
        fileIndex: Int,
        local: LocalIdentity,
        clientIdentity: TlsIdentity,
        cancelHandle: TransferCancelHandle,
        preferredChunkBytes: Int = ProtocolV2Constants.PREFERRED_CHUNK_BYTES,
        outboundStore: OutboundResumeStore? = null,
        alreadyCompletedBytes: Long = 0L,
        onEvent: (TransferEvent) -> Unit
    ): V2SendOutcome = withContext(Dispatchers.IO) {
        val pair = handle.files.firstOrNull { it.second.index == fileIndex }
            ?: return@withContext V2SendOutcome(
                V2TransferState.FAILED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                errorCode = FerrashErrorCode.RESUME_MANIFEST_MISMATCH, errorMessage = "File index $fileIndex not in handle."
            )
        val (source, entry) = pair
        val totalBytes = handle.files.sumOf { it.second.sizeBytes }
        val summaryName = summarizeFileNames(handle.files.map { it.second.name })

        // Pre-validate source file existence & size BEFORE dialing TCP so modified/deleted files fail fast.
        if (source.sizeBytes != entry.sizeBytes) {
            return@withContext V2SendOutcome(
                V2TransferState.FAILED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                errorCode = FerrashErrorCode.RESUME_MANIFEST_MISMATCH,
                errorMessage = "Source file changed before resume (expected ${entry.sizeBytes} B, found ${source.sizeBytes} B)."
            )
        }
        try {
            source.openInputStream().close()
        } catch (e: Exception) {
            return@withContext V2SendOutcome(
                V2TransferState.FAILED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                errorCode = FerrashErrorCode.RESUME_MANIFEST_MISMATCH,
                errorMessage = "Source file cannot be read before resume: ${e.message}"
            )
        }

        if (cancelHandle.cancelled.get()) {
            outboundStore?.remove(handle.transferId)
            emitCancelled(onEvent, handle.transferId, TransferDirection.SENT, handle.targetName, summaryName, totalBytes, "Transfer dibatalkan oleh pengirim.")
            return@withContext V2SendOutcome(V2TransferState.CANCELLED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
        }

        outboundStore?.updateState(
            transferId = handle.transferId,
            transferredBytes = alreadyCompletedBytes,
            completedFileIndex = null,
            status = OutboundResumeStatus.RESUMING,
            lastError = null
        )
        onEvent(
            TransferEvent.Progress(
                TransferProgressUpdate(
                    transferId = handle.transferId,
                    direction = TransferDirection.SENT,
                    peerName = handle.targetName,
                    currentFileName = entry.name,
                    currentFileIndex = entry.index + 1,
                    totalFiles = handle.files.size,
                    transferredBytes = alreadyCompletedBytes,
                    totalBytes = totalBytes,
                    speedMbPerSec = 0f,
                    etaSeconds = null,
                    status = TransferStatus.RESUMING,
                    detailMessage = "Melanjutkan transfer ke ${handle.targetName}..."
                )
            )
        )

        val tlsConn = try {
            FerrashTls.connectTls(
                host = handle.targetHost,
                port = handle.targetPort,
                connectTimeoutMs = FerrashConnection.CONNECT_TIMEOUT_MS,
                handshakeTimeoutMs = FerrashConnection.HANDSHAKE_TIMEOUT_MS,
                expectedFingerprint = handle.expectedFingerprint,
                clientIdentity = clientIdentity,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V2)
            )
        } catch (e: Exception) {
            return@withContext V2SendOutcome(
                V2TransferState.FAILED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                errorCode = classifyTlsException(e), errorMessage = e.message
            )
        }

        val socket = tlsConn.socket
        if (tlsConn.negotiatedAlpn != ProtocolV2Constants.ALPN_V2) {
            FerrashTls.closeGracefully(socket)
            return@withContext V2SendOutcome(
                V2TransferState.FAILED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                errorCode = FerrashErrorCode.UNSUPPORTED_VERSION, errorMessage = "Peer does not support v2 resume."
            )
        }
        cancelHandle.attachSocket(socket)
        val msgId = AtomicLong(1L)
        val readBuf = ByteArray(ProtocolV2Constants.MAX_CHUNK_BYTES)

        try {
            val input = DataInputStream(BufferedInputStream(socket.inputStream, STREAM_BUFFER_SIZE))
            val output = BufferedOutputStream(socket.outputStream, STREAM_BUFFER_SIZE)

            socket.soTimeout = FerrashConnection.HANDSHAKE_TIMEOUT_MS
            val resumeHelloMsgId = nextMsgId(msgId)
            val lastServerMsgId = AtomicLong(0L)
            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.SESSION_HELLO, 0, 0L, resumeHelloMsgId,
                V2FrameBody.SessionHello(
                    protocolMinor = ProtocolV2Constants.PROTOCOL_V2_MINOR,
                    deviceId = local.deviceId,
                    deviceName = local.deviceName,
                    deviceType = local.deviceType,
                    listenPort = local.listenPort,
                    clientNonce = FerrashTls.generateCsprngHex256(),
                    minChunkBytes = ProtocolV2Constants.MIN_CHUNK_BYTES,
                    preferredChunkBytes = preferredChunkBytes.coerceIn(ProtocolV2Constants.MIN_CHUNK_BYTES, ProtocolV2Constants.MAX_CHUNK_BYTES),
                    maxChunkBytes = ProtocolV2Constants.MAX_CHUNK_BYTES
                )
            )
            val ackFrame = FerrashProtocolV2.readFrameInto(input, readBuf, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            try {
                checkMonotonicPeerMsgId(lastServerMsgId, ackFrame.header.msgId)
            } catch (e: FerrashProtocolV2Exception) {
                return@withContext V2SendOutcome(V2TransferState.FAILED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = e.errorCode, errorMessage = e.message)
            }
            val ack = ackFrame.body as? V2FrameBody.SessionAck
                ?: return@withContext V2SendOutcome(V2TransferState.FAILED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = FerrashErrorCode.UNEXPECTED_MESSAGE, errorMessage = "Expected SESSION_ACK")
            if (ack.inReplyTo != resumeHelloMsgId) {
                return@withContext V2SendOutcome(V2TransferState.FAILED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = FerrashErrorCode.UNEXPECTED_MESSAGE, errorMessage = "SESSION_ACK in_reply_to mismatch")
            }
            if (!ack.accepted) {
                val code = FerrashErrorCode.fromCode(ack.errorCode ?: 0) ?: FerrashErrorCode.AUTH_FAILED
                return@withContext V2SendOutcome(V2TransferState.REJECTED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, errorCode = code, errorMessage = ack.reason)
            }
            val negotiatedChunk = ack.negotiatedChunkBytes
            val streamId = 1L

            // 1. Send RESUME_REQUEST
            socket.soTimeout = STREAM_IO_TIMEOUT_MS
            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.RESUME_REQUEST, 0, streamId, nextMsgId(msgId),
                V2FrameBody.ResumeRequest(
                    transferId = handle.transferId,
                    resumeToken = handle.resumeToken,
                    manifestSha256 = handle.manifestSha256,
                    fileIndex = entry.index,
                    expectedSizeBytes = entry.sizeBytes
                )
            )

            // 2. Read RESUME_ACCEPT or RESUME_REJECT
            val acceptFrame = FerrashProtocolV2.readFrameInto(input, readBuf, negotiatedChunk)
            try {
                checkMonotonicPeerMsgId(lastServerMsgId, acceptFrame.header.msgId)
            } catch (e: FerrashProtocolV2Exception) {
                return@withContext V2SendOutcome(V2TransferState.FAILED, handle.transferId, negotiatedChunk, errorCode = e.errorCode, errorMessage = e.message)
            }
            val accept = when (val b = acceptFrame.body) {
                is V2FrameBody.ResumeAccept -> b
                is V2FrameBody.ResumeReject -> {
                    val code = FerrashErrorCode.fromCode(b.errorCode) ?: FerrashErrorCode.RESUME_TOKEN_INVALID
                    return@withContext V2SendOutcome(V2TransferState.REJECTED, handle.transferId, negotiatedChunk, errorCode = code, errorMessage = b.reason)
                }
                else -> {
                    return@withContext V2SendOutcome(V2TransferState.FAILED, handle.transferId, negotiatedChunk, errorCode = FerrashErrorCode.UNEXPECTED_MESSAGE, errorMessage = "Expected RESUME_ACCEPT")
                }
            }

            if (accept.resumeOffset <= 0L || accept.resumeOffset > entry.sizeBytes) {
                return@withContext V2SendOutcome(
                    V2TransferState.FAILED, handle.transferId, negotiatedChunk,
                    errorCode = FerrashErrorCode.RESUME_PREFIX_MISMATCH,
                    errorMessage = "Invalid resume offset (${accept.resumeOffset} B) returned by receiver."
                )
            }

            // 3. Verify local source prefix SHA-256 matches receiver's prefix_sha256
            val sourceStream = BufferedInputStream(source.openInputStream(), STREAM_BUFFER_SIZE)
            try {
                val (localPrefixHex, liveHasher) = try {
                    ResumeStore.computeStreamPrefixSha256(sourceStream, accept.resumeOffset)
                } catch (e: FerrashProtocolV2Exception) {
                    FerrashProtocolV2.writeJsonFrame(
                        output, MsgTypeV2.RESUME_STATUS, 0, streamId, nextMsgId(msgId),
                        V2FrameBody.ResumeStatus(handle.transferId, entry.index, prefixMatched = false, resumeOffset = accept.resumeOffset, inReplyTo = acceptFrame.header.msgId)
                    )
                    return@withContext V2SendOutcome(V2TransferState.FAILED, handle.transferId, negotiatedChunk, errorCode = e.errorCode, errorMessage = e.message)
                }

                val prefixOk = localPrefixHex.equals(accept.prefixSha256, ignoreCase = true)
                FerrashProtocolV2.writeJsonFrame(
                    output, MsgTypeV2.RESUME_STATUS, 0, streamId, nextMsgId(msgId),
                    V2FrameBody.ResumeStatus(handle.transferId, entry.index, prefixMatched = prefixOk, resumeOffset = accept.resumeOffset, inReplyTo = acceptFrame.header.msgId)
                )
                if (!prefixOk) {
                    runCatching { FerrashProtocolV2.readFrameInto(input, readBuf, negotiatedChunk) }
                    return@withContext V2SendOutcome(
                        V2TransferState.FAILED, handle.transferId, negotiatedChunk,
                        errorCode = FerrashErrorCode.RESUME_PREFIX_MISMATCH,
                        errorMessage = "Source file changed or partial file corrupted (prefix SHA-256 mismatch)."
                    )
                }

                // 4. Stream remaining bytes [resumeOffset, sizeBytes) using the already-positioned stream & hasher!
                val creditRemaining = AtomicInteger(accept.initialWindowBytes)
                val coalescedBuf = ByteArray(ProtocolV2Constants.FRAME_HEADER_LEN + ProtocolV2Constants.CHUNK_SUBHEADER_LEN + negotiatedChunk)
                val tracker = SpeedTracker()
                val overallSent = AtomicLong(alreadyCompletedBytes + accept.resumeOffset)

                val sendRes = sendSingleV2File(
                    socket = socket,
                    input = input,
                    output = output,
                    streamId = streamId,
                    transferId = handle.transferId,
                    targetName = handle.targetName,
                    totalBytes = totalBytes,
                    totalFiles = handle.files.size,
                    source = source,
                    entry = entry,
                    startOffset = accept.resumeOffset,
                    preOpenedStream = sourceStream,
                    initialHasher = liveHasher,
                    negotiatedChunk = negotiatedChunk,
                    creditRemaining = creditRemaining,
                    coalescedBuf = coalescedBuf,
                    readBuf = readBuf,
                    cancelHandle = cancelHandle,
                    tracker = tracker,
                    overallSent = overallSent,
                    msgId = msgId,
                    lastServerMsgId = lastServerMsgId,
                    onEvent = onEvent
                )
                when (sendRes) {
                    is SendFileOutcome.Verified -> {
                        val comp = runCatching { FerrashProtocolV2.readFrameInto(input, readBuf, negotiatedChunk) }.getOrNull()
                        val compMonotonic = comp != null &&
                            runCatching { checkMonotonicPeerMsgId(lastServerMsgId, comp.header.msgId) }.isSuccess
                        val rc = if (compMonotonic) comp?.body as? V2FrameBody.ResumeComplete else null
                        if (rc?.ok == true) {
                            outboundStore?.updateState(
                                transferId = handle.transferId,
                                transferredBytes = overallSent.get(),
                                completedFileIndex = entry.index,
                                status = OutboundResumeStatus.RESUMING,
                                lastError = null
                            )
                            if (rc.verifiedFiles >= handle.files.size) {
                                outboundStore?.remove(handle.transferId)
                                onEvent(
                                    TransferEvent.Completed(
                                        transferId = handle.transferId,
                                        direction = TransferDirection.SENT,
                                        peerName = handle.targetName,
                                        summaryName = summaryName,
                                        totalBytes = totalBytes,
                                        savedLabels = emptyList()
                                    )
                                )
                            }
                            V2SendOutcome(V2TransferState.COMPLETED, handle.transferId, negotiatedChunk)
                        } else {
                            V2SendOutcome(V2TransferState.FAILED, handle.transferId, negotiatedChunk, errorCode = FerrashErrorCode.INTEGRITY_MISMATCH, errorMessage = "Missing RESUME_COMPLETE")
                        }
                    }
                    is SendFileOutcome.Paused -> {
                        outboundStore?.updateState(
                            transferId = handle.transferId,
                            transferredBytes = overallSent.get(),
                            completedFileIndex = null,
                            status = OutboundResumeStatus.PAUSED,
                            lastError = null
                        )
                        emitInterrupted(
                            onEvent,
                            handle.transferId,
                            TransferDirection.SENT,
                            handle.targetName,
                            summaryName,
                            overallSent.get(),
                            totalBytes,
                            canResume = true,
                            error = "",
                            isPaused = true
                        )
                        V2SendOutcome(V2TransferState.INTERRUPTED, handle.transferId, negotiatedChunk, resumeHandle = handle)
                    }
                    is SendFileOutcome.Cancelled -> {
                        outboundStore?.remove(handle.transferId)
                        emitCancelled(onEvent, handle.transferId, TransferDirection.SENT, handle.targetName, summaryName, totalBytes, sendRes.reason)
                        V2SendOutcome(V2TransferState.CANCELLED, handle.transferId, negotiatedChunk)
                    }
                    is SendFileOutcome.Interrupted -> {
                        outboundStore?.updateState(
                            transferId = handle.transferId,
                            transferredBytes = overallSent.get(),
                            completedFileIndex = null,
                            status = OutboundResumeStatus.INTERRUPTED,
                            lastError = sendRes.message
                        )
                        emitInterrupted(
                            onEvent,
                            handle.transferId,
                            TransferDirection.SENT,
                            handle.targetName,
                            summaryName,
                            overallSent.get(),
                            totalBytes,
                            canResume = true,
                            error = sendRes.message
                        )
                        V2SendOutcome(V2TransferState.INTERRUPTED, handle.transferId, negotiatedChunk, resumeHandle = handle, errorCode = sendRes.code, errorMessage = sendRes.message)
                    }
                    is SendFileOutcome.Failed -> {
                        V2SendOutcome(V2TransferState.FAILED, handle.transferId, negotiatedChunk, errorCode = sendRes.code, errorMessage = sendRes.message)
                    }
                }
            } finally {
                runCatching { sourceStream.close() }
            }
        } catch (e: Exception) {
            if (cancelHandle.cancelled.get()) {
                outboundStore?.remove(handle.transferId)
                emitCancelled(onEvent, handle.transferId, TransferDirection.SENT, handle.targetName, summaryName, totalBytes, "Transfer dibatalkan oleh pengirim.")
                V2SendOutcome(V2TransferState.CANCELLED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
            } else {
                val persisted = outboundStore?.get(handle.transferId)
                val progressBytes = persisted?.transferredBytes ?: alreadyCompletedBytes
                outboundStore?.updateState(
                    transferId = handle.transferId,
                    transferredBytes = progressBytes,
                    completedFileIndex = null,
                    status = OutboundResumeStatus.INTERRUPTED,
                    lastError = e.message ?: "Connection interrupted"
                )
                emitInterrupted(
                    onEvent,
                    handle.transferId,
                    TransferDirection.SENT,
                    handle.targetName,
                    summaryName,
                    progressBytes,
                    totalBytes,
                    canResume = true,
                    error = e.message ?: "Connection interrupted"
                )
                V2SendOutcome(V2TransferState.INTERRUPTED, handle.transferId, ProtocolV2Constants.DEFAULT_CHUNK_BYTES, resumeHandle = handle, errorCode = FerrashErrorCode.TRANSFER_INTERRUPTED, errorMessage = e.message)
            }
        } finally {
            FerrashTls.closeGracefully(socket)
        }
    }

    private sealed class SendFileOutcome {
        data class Verified(val sha256: String) : SendFileOutcome()
        data class Paused(val reason: String) : SendFileOutcome()
        data class Cancelled(val reason: String) : SendFileOutcome()
        data class Interrupted(val code: FerrashErrorCode, val message: String) : SendFileOutcome()
        data class Failed(val code: FerrashErrorCode, val message: String) : SendFileOutcome()
    }

    private fun sendSingleV2File(
        socket: SSLSocket,
        input: DataInputStream,
        output: BufferedOutputStream,
        streamId: Long,
        transferId: String,
        targetName: String,
        totalBytes: Long,
        totalFiles: Int,
        source: TransferFileSource,
        entry: FileEntryV2,
        startOffset: Long,
        preOpenedStream: BufferedInputStream?,
        initialHasher: MessageDigest,
        negotiatedChunk: Int,
        creditRemaining: AtomicInteger,
        coalescedBuf: ByteArray,
        readBuf: ByteArray,
        cancelHandle: TransferCancelHandle,
        tracker: SpeedTracker,
        overallSent: AtomicLong,
        msgId: AtomicLong,
        lastServerMsgId: AtomicLong,
        onEvent: (TransferEvent) -> Unit
    ): SendFileOutcome {
        if (cancelHandle.cancelled.get()) {
            sendV2Cancel(output, streamId, nextMsgId(msgId), transferId, keepPartial = false, reason = "Cancelled by sender.")
            return SendFileOutcome.Cancelled("Transfer dibatalkan oleh pengirim.")
        }

        socket.soTimeout = STREAM_IO_TIMEOUT_MS
        FerrashProtocolV2.writeJsonFrame(
            output, MsgTypeV2.FILE_START, 0, streamId, nextMsgId(msgId),
            V2FrameBody.FileStart(transferId, entry.index, startOffset, entry.sizeBytes)
        )

        val (initSpeed, initEta) = tracker.metrics(overallSent.get(), totalBytes)
        onEvent(
            TransferEvent.Progress(
                TransferProgressUpdate(
                    transferId = transferId,
                    direction = TransferDirection.SENT,
                    peerName = targetName,
                    currentFileName = entry.name,
                    currentFileIndex = entry.index + 1,
                    totalFiles = totalFiles,
                    transferredBytes = overallSent.get(),
                    totalBytes = totalBytes,
                    speedMbPerSec = initSpeed,
                    etaSeconds = initEta,
                    status = TransferStatus.TRANSFERRING,
                    detailMessage = "Mengirim file ${entry.index + 1} dari $totalFiles..."
                )
            )
        )

        val payloadOffset = ProtocolV2Constants.FRAME_HEADER_LEN + ProtocolV2Constants.CHUNK_SUBHEADER_LEN
        val sha = initialHasher
        var fileOffset = startOffset
        val fileStream = preOpenedStream ?: BufferedInputStream(source.openInputStream(), STREAM_BUFFER_SIZE)
        val shouldCloseStream = preOpenedStream == null

        try {
            while (fileOffset < entry.sizeBytes) {
                if (cancelHandle.cancelled.get()) {
                    sendV2Cancel(output, streamId, nextMsgId(msgId), transferId, keepPartial = false, reason = "Cancelled by sender.")
                    return SendFileOutcome.Cancelled("Transfer dibatalkan oleh pengirim.")
                }
                if (cancelHandle.pauseRequested.get()) {
                    sendV2Cancel(output, streamId, nextMsgId(msgId), transferId, keepPartial = true, reason = "Paused by sender.")
                    runCatching { output.flush() }
                    return SendFileOutcome.Paused("Transfer paused by sender.")
                }

                val remaining = (entry.sizeBytes - fileOffset).coerceAtMost(negotiatedChunk.toLong()).toInt()
                val read = fileStream.read(coalescedBuf, payloadOffset, remaining)
                if (read <= 0) {
                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.STORAGE_IO_ERROR, "Source file modified/truncated mid-transfer.")
                    return SendFileOutcome.Failed(FerrashErrorCode.STORAGE_IO_ERROR, "Source file shrank during transfer.")
                }

                // Wait for WINDOW_UPDATE credit with absolute deadline & tiny-credit/ping guard (F9).
                if (creditRemaining.get() < read) {
                    val creditDeadlineMs = System.currentTimeMillis() + WINDOW_WAIT_DEADLINE_MS
                    var tinyCredits = 0
                    var nonCreditFrames = 0
                    while (creditRemaining.get() < read) {
                        if (cancelHandle.pauseRequested.get()) {
                            sendV2Cancel(output, streamId, nextMsgId(msgId), transferId, keepPartial = true, reason = "Paused by sender.")
                            runCatching { output.flush() }
                            return SendFileOutcome.Paused("Transfer paused by sender.")
                        }
                        val remCreditMs = creditDeadlineMs - System.currentTimeMillis()
                        if (remCreditMs <= 0L) {
                            return SendFileOutcome.Interrupted(
                                FerrashErrorCode.TRANSFER_INTERRUPTED,
                                "Timed out waiting for WINDOW_UPDATE credit."
                            )
                        }
                        socket.soTimeout = remCreditMs.coerceAtMost(STREAM_IO_TIMEOUT_MS.toLong()).toInt().coerceAtLeast(1)
                        output.flush()
                        val ctrl = FerrashProtocolV2.readFrameInto(input, readBuf, negotiatedChunk)
                        try {
                            checkMonotonicPeerMsgId(lastServerMsgId, ctrl.header.msgId)
                        } catch (e: FerrashProtocolV2Exception) {
                            sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Non-monotonic server msg_id")
                            return SendFileOutcome.Failed(e.errorCode, e.message ?: "Non-monotonic server msg_id")
                        }
                        when (val b = ctrl.body) {
                            is V2FrameBody.WindowUpdate -> {
                                if (b.creditBytes <= 0) {
                                    sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.MALFORMED_FRAME, "Zero WINDOW_UPDATE credit.")
                                    return SendFileOutcome.Failed(FerrashErrorCode.MALFORMED_FRAME, "Zero WINDOW_UPDATE credit.")
                                }
                                if (b.creditBytes < MIN_USEFUL_WINDOW_CREDIT) {
                                    tinyCredits++
                                    if (tinyCredits >= MAX_CONSECUTIVE_TINY_CREDITS) {
                                        sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.TRANSFER_INTERRUPTED, "Excessive tiny WINDOW_UPDATE credits.")
                                        return SendFileOutcome.Interrupted(FerrashErrorCode.TRANSFER_INTERRUPTED, "Peer sent excessive tiny WINDOW_UPDATE credits.")
                                    }
                                } else {
                                    tinyCredits = 0
                                }
                                creditRemaining.addAndGet(b.creditBytes)
                            }
                            is V2FrameBody.TransferCancel -> return SendFileOutcome.Cancelled(b.reason)
                            is V2FrameBody.Error -> {
                                val code = FerrashErrorCode.fromCode(b.errorCode) ?: FerrashErrorCode.TRANSFER_INTERRUPTED
                                return SendFileOutcome.Failed(code, b.message)
                            }
                            is V2FrameBody.Ping -> {
                                nonCreditFrames++
                                if (nonCreditFrames > MAX_CONSECUTIVE_NON_DATA_FRAMES) {
                                    return SendFileOutcome.Interrupted(FerrashErrorCode.TRANSFER_INTERRUPTED, "Too many PING frames while awaiting WINDOW_UPDATE.")
                                }
                                writePong(output, nextMsgId(msgId), b.data)
                            }
                            else -> return SendFileOutcome.Failed(FerrashErrorCode.UNEXPECTED_MESSAGE, "Unexpected control frame while awaiting WINDOW_UPDATE.")
                        }
                    }
                    socket.soTimeout = STREAM_IO_TIMEOUT_MS
                }

                sha.update(coalescedBuf, payloadOffset, read)
                FerrashProtocolV2.writeChunkInPlace(
                    out = output,
                    streamId = streamId,
                    msgId = nextMsgId(msgId),
                    fileIndex = entry.index,
                    byteOffset = fileOffset,
                    coalescedBuf = coalescedBuf,
                    dataLen = read,
                    negotiatedMaxChunk = negotiatedChunk
                )
                creditRemaining.addAndGet(-read)
                fileOffset += read
                val overall = overallSent.addAndGet(read.toLong())

                if (tracker.shouldEmit()) {
                    val (speed, eta) = tracker.metrics(overall, totalBytes)
                    onEvent(
                        TransferEvent.Progress(
                            TransferProgressUpdate(
                                transferId = transferId,
                                direction = TransferDirection.SENT,
                                peerName = targetName,
                                currentFileName = entry.name,
                                currentFileIndex = entry.index + 1,
                                totalFiles = totalFiles,
                                transferredBytes = overall,
                                totalBytes = totalBytes,
                                speedMbPerSec = speed,
                                etaSeconds = eta,
                                status = TransferStatus.TRANSFERRING,
                                detailMessage = "Mengirim file ${entry.index + 1} dari $totalFiles..."
                            )
                        )
                    )
                }
            }

            // Detect source file growth mid-transfer
            if (fileStream.read() != -1) {
                sendV2Error(output, streamId, nextMsgId(msgId), FerrashErrorCode.STORAGE_IO_ERROR, "Source file grew during transfer.")
                return SendFileOutcome.Failed(FerrashErrorCode.STORAGE_IO_ERROR, "Source file was modified during transfer.")
            }
        } catch (e: Exception) {
            return when {
                cancelHandle.cancelled.get() -> SendFileOutcome.Cancelled("Transfer dibatalkan oleh pengirim.")
                cancelHandle.pauseRequested.get() -> SendFileOutcome.Paused("Transfer paused by sender.")
                else -> SendFileOutcome.Interrupted(
                    FerrashErrorCode.TRANSFER_INTERRUPTED,
                    "Connection interrupted while sending '${entry.name}': ${e.message}"
                )
            }
        } finally {
            if (shouldCloseStream) runCatching { fileStream.close() }
        }

        val shaHex = digestToHexLower(sha.digest())
        try {
            FerrashProtocolV2.writeJsonFrame(
                output, MsgTypeV2.FILE_DONE, 0, streamId, nextMsgId(msgId),
                V2FrameBody.FileDone(transferId, entry.index, fileOffset, shaHex)
            )

            // Read FILE_VERIFIED (tolerating trailing WINDOW_UPDATE or PING frames)
            while (true) {
                val reply = FerrashProtocolV2.readFrameInto(input, readBuf, negotiatedChunk)
                try {
                    checkMonotonicPeerMsgId(lastServerMsgId, reply.header.msgId)
                } catch (e: FerrashProtocolV2Exception) {
                    sendV2Error(output, streamId, nextMsgId(msgId), e.errorCode, e.message ?: "Non-monotonic server msg_id")
                    return SendFileOutcome.Failed(e.errorCode, e.message ?: "Non-monotonic server msg_id")
                }
                when (val b = reply.body) {
                    is V2FrameBody.WindowUpdate -> creditRemaining.addAndGet(b.creditBytes)
                    is V2FrameBody.Ping -> writePong(output, nextMsgId(msgId), b.data)
                    is V2FrameBody.TransferCancel -> return SendFileOutcome.Cancelled(b.reason)
                    is V2FrameBody.FileVerified -> {
                        if (b.transferId != transferId || b.fileIndex != entry.index) {
                            return SendFileOutcome.Failed(FerrashErrorCode.MALFORMED_FRAME, "FILE_VERIFIED index mismatch.")
                        }
                        return if (b.ok) {
                            SendFileOutcome.Verified(shaHex)
                        } else {
                            val code = FerrashErrorCode.fromCode(b.errorCode ?: 0) ?: FerrashErrorCode.INTEGRITY_MISMATCH
                            SendFileOutcome.Failed(code, b.message ?: "Receiver verification failed.")
                        }
                    }
                    is V2FrameBody.Error -> {
                        val code = FerrashErrorCode.fromCode(b.errorCode) ?: FerrashErrorCode.INTEGRITY_MISMATCH
                        return SendFileOutcome.Failed(code, b.message)
                    }
                    else -> return SendFileOutcome.Failed(FerrashErrorCode.UNEXPECTED_MESSAGE, "Expected FILE_VERIFIED.")
                }
            }
        } catch (e: Exception) {
            return if (cancelHandle.cancelled.get()) {
                SendFileOutcome.Cancelled("Transfer dibatalkan oleh pengirim.")
            } else {
                SendFileOutcome.Interrupted(
                    FerrashErrorCode.TRANSFER_INTERRUPTED,
                    "Connection interrupted while verifying '${entry.name}': ${e.message}"
                )
            }
        }
    }

    /**
     * Awaits receiver user approval while concurrently monitoring the socket for sender `TRANSFER_CANCEL`
     * or disconnect (fixes V1-08 cleanly without risking partial-header loss on timeout slices).
     */
    private suspend fun awaitApprovalWithSenderCancelWatch(
        socket: SSLSocket,
        input: DataInputStream,
        output: BufferedOutputStream,
        chunkBuf: ByteArray,
        negotiatedChunk: Int,
        msgId: AtomicLong,
        decisionDeferred: CompletableDeferred<IncomingApproval>,
        cancelHandle: TransferCancelHandle,
        senderCancelReason: AtomicReference<String?>
    ): IncomingApproval? = coroutineScope {
        val watcher = launch(Dispatchers.IO) {
            while (!decisionDeferred.isCompleted && !cancelHandle.cancelled.get()) {
                try {
                    socket.soTimeout = APPROVAL_POLL_SLICE_MS
                    val firstByte = input.read()
                    if (firstByte == -1) {
                        val msg = "Pengirim memutuskan koneksi sebelum disetujui."
                        senderCancelReason.compareAndSet(null, msg)
                        decisionDeferred.complete(IncomingApproval(false, reason = msg))
                        break
                    }
                    // Byte 0 arrived: switch to full I/O timeout and decode remaining 15 header bytes + payload!
                    socket.soTimeout = STREAM_IO_TIMEOUT_MS
                    val rawHdr = ByteArray(ProtocolV2Constants.FRAME_HEADER_LEN)
                    rawHdr[0] = firstByte.toByte()
                    input.readFully(rawHdr, 1, ProtocolV2Constants.FRAME_HEADER_LEN - 1)
                    val header = FrameHeaderV2.decodeAndValidate(rawHdr, negotiatedChunk)
                    val frame = readFrameBodyAfterHeader(input, header, chunkBuf)
                    when (val b = frame.body) {
                        is V2FrameBody.TransferCancel -> {
                            val msg = b.reason.ifBlank { "Transfer dibatalkan oleh pengirim." }
                            senderCancelReason.compareAndSet(null, msg)
                            decisionDeferred.complete(IncomingApproval(false, reason = msg))
                            break
                        }
                        is V2FrameBody.Ping -> {
                            writePong(output, nextMsgId(msgId), b.data)
                        }
                        else -> {
                            val msg = "Pesan tak terduga saat menunggu persetujuan."
                            senderCancelReason.compareAndSet(null, msg)
                            decisionDeferred.complete(IncomingApproval(false, reason = msg))
                            break
                        }
                    }
                } catch (_: SocketTimeoutException) {
                    // Normal 200ms idle poll slice; ZERO bytes consumed from TLS stream.
                } catch (_: Exception) {
                    if (!decisionDeferred.isCompleted) {
                        val msg = "Pengirim memutuskan koneksi sebelum disetujui."
                        senderCancelReason.compareAndSet(null, msg)
                        decisionDeferred.complete(IncomingApproval(false, reason = msg))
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
        approval
    }

    private fun readFrameBodyAfterHeader(
        input: DataInputStream,
        header: FrameHeaderV2,
        chunkBuf: ByteArray
    ): V2Frame {
        val body: V2FrameBody = when (header.msgType) {
            MsgTypeV2.FILE_CHUNK -> {
                val dataLen = header.payloadLen - ProtocolV2Constants.CHUNK_SUBHEADER_LEN
                val sub = ByteArray(ProtocolV2Constants.CHUNK_SUBHEADER_LEN)
                input.readFully(sub)
                val bb = ByteBuffer.wrap(sub).order(ByteOrder.BIG_ENDIAN)
                val idx = bb.int
                val off = bb.long
                input.readFully(chunkBuf, 0, dataLen)
                V2FrameBody.FileChunk(idx, off, dataLen)
            }
            MsgTypeV2.WINDOW_UPDATE -> V2FrameBody.WindowUpdate(input.readInt())
            MsgTypeV2.PING, MsgTypeV2.PONG -> {
                val data = ByteArray(header.payloadLen)
                input.readFully(data)
                if (header.msgType == MsgTypeV2.PING) V2FrameBody.Ping(data) else V2FrameBody.Pong(data)
            }
            else -> {
                val raw = ByteArray(header.payloadLen)
                input.readFully(raw)
                // Re-use readFrameInto validation via JSON codec by reconstructing header+raw in memory
                val combined = ByteArray(ProtocolV2Constants.FRAME_HEADER_LEN + raw.size)
                System.arraycopy(header.encode(), 0, combined, 0, ProtocolV2Constants.FRAME_HEADER_LEN)
                System.arraycopy(raw, 0, combined, ProtocolV2Constants.FRAME_HEADER_LEN, raw.size)
                return FerrashProtocolV2.readFrameInto(
                    DataInputStream(combined.inputStream()),
                    chunkBuf,
                    ProtocolV2Constants.MAX_CHUNK_BYTES
                )
            }
        }
        FerrashProtocolV2.validateBody(body)
        return V2Frame(header, body)
    }

    private fun writePong(output: BufferedOutputStream, msgId: Long, payload: ByteArray) {
        runCatching {
            val safe = if (payload.isEmpty()) byteArrayOf(0) else payload.copyOf(payload.size.coerceAtMost(64))
            val hdr = FrameHeaderV2(
                version = ProtocolV2Constants.WIRE_VERSION_V2.toInt(),
                flags = ProtocolV2Constants.FLAG_PRIORITY,
                msgType = MsgTypeV2.PONG,
                reserved = 0,
                streamId = 0L,
                msgId = msgId,
                payloadLen = safe.size
            ).encode()
            val out = ByteArray(hdr.size + safe.size)
            System.arraycopy(hdr, 0, out, 0, hdr.size)
            System.arraycopy(safe, 0, out, hdr.size, safe.size)
            output.write(out)
            output.flush()
        }
    }

    private fun sendV2Reject(
        output: BufferedOutputStream,
        streamId: Long,
        msgId: Long,
        transferId: String,
        code: FerrashErrorCode,
        reason: String
    ) {
        runCatching {
            FerrashProtocolV2.writeJsonFrame(
                output,
                MsgTypeV2.TRANSFER_DECISION,
                ProtocolV2Constants.FLAG_END_STREAM or ProtocolV2Constants.FLAG_PRIORITY,
                streamId,
                msgId,
                V2FrameBody.TransferDecision(
                    transferId = transferId,
                    accepted = false,
                    initialWindowBytes = 0,
                    errorCode = code.code,
                    reason = reason
                )
            )
        }
    }

    private fun sendResumeReject(
        output: BufferedOutputStream,
        streamId: Long,
        msgId: Long,
        transferId: String,
        fileIndex: Int,
        code: FerrashErrorCode,
        reason: String
    ) {
        runCatching {
            FerrashProtocolV2.writeJsonFrame(
                output,
                MsgTypeV2.RESUME_REJECT,
                ProtocolV2Constants.FLAG_END_STREAM or ProtocolV2Constants.FLAG_PRIORITY,
                streamId,
                msgId,
                V2FrameBody.ResumeReject(transferId, fileIndex, code.code, reason)
            )
        }
    }

    private fun sendV2Cancel(
        output: BufferedOutputStream,
        streamId: Long,
        msgId: Long,
        transferId: String,
        keepPartial: Boolean,
        reason: String
    ) {
        runCatching {
            FerrashProtocolV2.writeJsonFrame(
                output,
                MsgTypeV2.TRANSFER_CANCEL,
                ProtocolV2Constants.FLAG_END_STREAM or ProtocolV2Constants.FLAG_PRIORITY,
                streamId,
                msgId,
                V2FrameBody.TransferCancel(transferId, FerrashErrorCode.RECEIVER_REJECTED.code, keepPartial, reason)
            )
        }
    }

    private fun sendV2Error(
        output: BufferedOutputStream,
        streamId: Long,
        msgId: Long,
        code: FerrashErrorCode,
        message: String
    ) {
        runCatching {
            FerrashProtocolV2.writeJsonFrame(
                output,
                MsgTypeV2.ERROR,
                ProtocolV2Constants.FLAG_END_STREAM or ProtocolV2Constants.FLAG_PRIORITY,
                streamId,
                msgId,
                V2FrameBody.Error(code.code, code.symbolic, message)
            )
        }
    }

    private fun classifyTlsException(e: Throwable): FerrashErrorCode {
        val msg = generateSequence(e) { it.cause }.joinToString(" | ") { it.message.orEmpty() }
        return when {
            "CERT_EXPIRED_OR_NOT_YET_VALID" in msg -> FerrashErrorCode.CERT_EXPIRED_OR_NOT_YET_VALID
            "fingerprint mismatch" in msg.lowercase() -> FerrashErrorCode.FINGERPRINT_MISMATCH
            "timed out" in msg.lowercase() -> FerrashErrorCode.CONN_TIMEOUT
            "refused" in msg.lowercase() -> FerrashErrorCode.CONN_REFUSED
            "unreachable" in msg.lowercase() -> FerrashErrorCode.HOST_UNREACHABLE
            else -> FerrashErrorCode.TLS_HANDSHAKE_FAILED
        }
    }

    private fun emitCancelled(
        onEvent: (TransferEvent) -> Unit,
        transferId: String,
        direction: TransferDirection,
        peerName: String,
        summaryName: String,
        totalBytes: Long,
        reason: String
    ) {
        onEvent(TransferEvent.Cancelled(transferId, direction, peerName, summaryName, totalBytes, reason))
    }

    private fun emitInterrupted(
        onEvent: (TransferEvent) -> Unit,
        transferId: String,
        direction: TransferDirection,
        peerName: String,
        summaryName: String,
        transferredBytes: Long,
        totalBytes: Long,
        canResume: Boolean,
        error: String,
        isPaused: Boolean = false
    ) {
        onEvent(
            TransferEvent.Interrupted(
                transferId = transferId,
                direction = direction,
                peerName = peerName,
                summaryName = summaryName,
                transferredBytes = transferredBytes,
                totalBytes = totalBytes,
                canResume = canResume,
                error = error,
                isPaused = isPaused
            )
        )
    }

    private fun emitFailed(
        onEvent: (TransferEvent) -> Unit,
        transferId: String,
        direction: TransferDirection,
        peerName: String,
        summaryName: String,
        totalBytes: Long,
        error: String
    ) {
        onEvent(TransferEvent.Failed(transferId, direction, peerName, summaryName, totalBytes, error))
    }
}
