package com.ferrash.app.network

import androidx.compose.runtime.Immutable
import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.Device
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.settings.AppLanguage
import com.ferrash.app.transfer.V2TransferEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.net.BindException
import java.net.ConnectException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.cert.CertificateException
import java.util.Locale
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import java.security.SecureRandom

/** Ordered connection lifecycle stages synchronized with Windows `DiagnosticStage`. */
enum class DiagnosticStage(val code: String, val stepIndex: Int) {
    DISCOVERY("DISCOVERY", 0),
    ADDRESS_RESOLUTION("ADDRESS_RESOLUTION", 1),
    TCP_CONNECTION("TCP_CONNECTION", 2),
    TLS_HANDSHAKE("TLS_HANDSHAKE", 3),
    APPLICATION_HANDSHAKE("APPLICATION_HANDSHAKE", 4),
    TRANSFER_INITIALIZATION("TRANSFER_INITIALIZATION", 5),
    READY("READY", 5)
}

/**
 * Stable machine-readable diagnostic error codes synchronized 1:1 with Windows
 * `src/network/diagnostics.rs::DiagnosticErrorCode`.
 */
enum class DiagnosticErrorCode(
    val code: String,
    val stage: DiagnosticStage,
    val isRetryable: Boolean,
    val autoRetryBackoffMs: Long? = null
) {
    OK("OK", DiagnosticStage.READY, false),

    // A. Discovery
    DISC_NOT_FOUND("DISC_NOT_FOUND", DiagnosticStage.DISCOVERY, false),
    DISC_TIMEOUT("DISC_TIMEOUT", DiagnosticStage.DISCOVERY, true),
    DISC_INVALID_RECORD("DISC_INVALID_RECORD", DiagnosticStage.DISCOVERY, false),
    DISC_DEVICE_UNAVAILABLE("DISC_DEVICE_UNAVAILABLE", DiagnosticStage.DISCOVERY, false),
    DISC_REGISTER_FAILED("DISC_REGISTER_FAILED", DiagnosticStage.DISCOVERY, false),

    // B. Address Resolution
    ADDR_NO_USABLE_IP("ADDR_NO_USABLE_IP", DiagnosticStage.ADDRESS_RESOLUTION, false),
    ADDR_IPV4_FAILED("ADDR_IPV4_FAILED", DiagnosticStage.ADDRESS_RESOLUTION, false),
    ADDR_IPV6_FAILED("ADDR_IPV6_FAILED", DiagnosticStage.ADDRESS_RESOLUTION, false),
    ADDR_IPV6_LINK_LOCAL_NO_SCOPE("ADDR_IPV6_LINK_LOCAL_NO_SCOPE", DiagnosticStage.ADDRESS_RESOLUTION, false),
    ADDR_INVALID_ENDPOINT("ADDR_INVALID_ENDPOINT", DiagnosticStage.ADDRESS_RESOLUTION, false),

    // C. TCP Connection
    TCP_TIMEOUT("TCP_TIMEOUT", DiagnosticStage.TCP_CONNECTION, true, 400L),
    TCP_REFUSED("TCP_REFUSED", DiagnosticStage.TCP_CONNECTION, true, 800L),
    TCP_NET_UNREACHABLE("TCP_NET_UNREACHABLE", DiagnosticStage.TCP_CONNECTION, false),
    TCP_HOST_UNREACHABLE("TCP_HOST_UNREACHABLE", DiagnosticStage.TCP_CONNECTION, false),
    TCP_RESET("TCP_RESET", DiagnosticStage.TCP_CONNECTION, true, 500L),
    TCP_ABORTED("TCP_ABORTED", DiagnosticStage.TCP_CONNECTION, true, 500L),
    TCP_PERMISSION_DENIED("TCP_PERMISSION_DENIED", DiagnosticStage.TCP_CONNECTION, false),
    TCP_SOCKET_ERROR("TCP_SOCKET_ERROR", DiagnosticStage.TCP_CONNECTION, false),

    // D. TLS Handshake (NEVER misclassified as TCP; security errors NEVER auto-retried)
    TLS_TIMEOUT("TLS_TIMEOUT", DiagnosticStage.TLS_HANDSHAKE, true),
    TLS_CERT_VALIDATION_FAILED("TLS_CERT_VALIDATION_FAILED", DiagnosticStage.TLS_HANDSHAKE, false),
    TLS_FINGERPRINT_MISMATCH("TLS_FINGERPRINT_MISMATCH", DiagnosticStage.TLS_HANDSHAKE, false),
    TLS_UNSUPPORTED_CONFIG("TLS_UNSUPPORTED_CONFIG", DiagnosticStage.TLS_HANDSHAKE, false),
    TLS_PEER_DISCONNECTED("TLS_PEER_DISCONNECTED", DiagnosticStage.TLS_HANDSHAKE, true),

    // E. Application Handshake
    HS_INVALID_PROTOCOL_VERSION("HS_INVALID_PROTOCOL_VERSION", DiagnosticStage.APPLICATION_HANDSHAKE, false),
    HS_INVALID_MESSAGE("HS_INVALID_MESSAGE", DiagnosticStage.APPLICATION_HANDSHAKE, false),
    HS_UNEXPECTED_MESSAGE("HS_UNEXPECTED_MESSAGE", DiagnosticStage.APPLICATION_HANDSHAKE, false),
    HS_TIMEOUT("HS_TIMEOUT", DiagnosticStage.APPLICATION_HANDSHAKE, true),
    HS_PEER_CLOSED("HS_PEER_CLOSED", DiagnosticStage.APPLICATION_HANDSHAKE, true),
    HS_AUTH_OR_TRUST_FAILED("HS_AUTH_OR_TRUST_FAILED", DiagnosticStage.APPLICATION_HANDSHAKE, false),

    // F. Transfer Initialization & Resume
    TX_RECEIVER_NOT_READY("TX_RECEIVER_NOT_READY", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    TX_REJECTED("TX_REJECTED", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    TX_DESTINATION_UNAVAILABLE("TX_DESTINATION_UNAVAILABLE", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    TX_INSUFFICIENT_STORAGE("TX_INSUFFICIENT_STORAGE", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    TX_FILE_PERMISSION_FAILED("TX_FILE_PERMISSION_FAILED", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    TRANSFER_INTERRUPTED("TRANSFER_INTERRUPTED", DiagnosticStage.TRANSFER_INITIALIZATION, true),
    RESUME_UNAVAILABLE("RESUME_UNAVAILABLE", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    RESUME_SOURCE_CHANGED("RESUME_SOURCE_CHANGED", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    RESUME_PARTIAL_MISSING("RESUME_PARTIAL_MISSING", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    RESUME_PARTIAL_CORRUPTED("RESUME_PARTIAL_CORRUPTED", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    RESUME_INVALID_OFFSET("RESUME_INVALID_OFFSET", DiagnosticStage.TRANSFER_INITIALIZATION, false),
    RESUME_EXPIRED("RESUME_EXPIRED", DiagnosticStage.TRANSFER_INITIALIZATION, false)
}

@Immutable
data class TechnicalDiagnosticDetails(
    val destinationIp: String? = null,
    val addressFamily: String? = null,
    val destinationPort: Int? = null,
    val localInterface: String? = null,
    val localIp: String? = null,
    val attemptedCandidates: List<String> = emptyList(),
    val protocolVersion: String? = null,
    val osError: String? = null,
    val elapsedMs: Long = 0L
)

@Immutable
data class DiagnosticCheckItem(
    val stage: DiagnosticStage,
    val label: String,
    val passed: Boolean,
    val detail: String,
    val errorCode: DiagnosticErrorCode
)

@Immutable
data class ConnectionDiagnostic(
    val connectionId: String,
    val deviceId: String?,
    val deviceName: String?,
    val stage: DiagnosticStage,
    val errorCode: DiagnosticErrorCode,
    val title: String,
    val description: String,
    val suggestedAction: String,
    val technicalDetails: String,
    val technical: TechnicalDiagnosticDetails,
    val isRetryable: Boolean,
    val timestampMs: Long,
    val checks: List<DiagnosticCheckItem> = emptyList()
) {
    val isSuccess: Boolean
        get() = errorCode == DiagnosticErrorCode.OK && stage == DiagnosticStage.READY

    fun relocalized(lang: AppLanguage): ConnectionDiagnostic {
        val (t, d, a) = ConnectionDiagnostics.localizedCopy(lang, errorCode)
        return copy(title = t, description = d, suggestedAction = a)
    }
}

class ConnectionDiagnosticException(
    val diagnostic: ConnectionDiagnostic,
    cause: Throwable? = null
) : IOException("[${diagnostic.errorCode.code}] ${diagnostic.title}: ${diagnostic.technicalDetails}", cause)

data class ResolvedCandidate(
    val raw: String,
    val inetAddress: InetAddress,
    val port: Int,
    val addressFamily: String,
    val priority: Int
)

/**
 * Smart Connection Diagnostics engine for Ferrash Android.
 *
 * Strictly separates TCP connection errors from TLS handshake and Application handshake errors,
 * validates IPv6 link-local scope IDs, performs bounded IPv6->IPv4 candidate fallback, and
 * provides a safe read-only `runReadOnlyDiagnostics()` probe without touching active transfers.
 */
object ConnectionDiagnostics {
    const val MAX_CANDIDATE_ATTEMPTS = 4
    const val MAX_TRANSIENT_RETRIES = 1

    fun buildDiagnostic(
        lang: AppLanguage,
        connectionId: String,
        deviceId: String?,
        deviceName: String?,
        errorCode: DiagnosticErrorCode,
        technical: TechnicalDiagnosticDetails,
        rawTechnicalError: String,
        checks: List<DiagnosticCheckItem> = emptyList()
    ): ConnectionDiagnostic {
        val (title, description, action) = localizedCopy(lang, errorCode)
        val safeRaw = sanitizeTechnicalDetail(rawTechnicalError)
        val finalTech = if (technical.osError == null && safeRaw.isNotEmpty()) {
            technical.copy(osError = safeRaw)
        } else {
            technical
        }
        return ConnectionDiagnostic(
            connectionId = connectionId,
            deviceId = deviceId,
            deviceName = deviceName,
            stage = errorCode.stage,
            errorCode = errorCode,
            title = title,
            description = description,
            suggestedAction = action,
            technicalDetails = safeRaw,
            technical = finalTech,
            isRetryable = errorCode.isRetryable,
            timestampMs = System.currentTimeMillis(),
            checks = checks
        )
    }

    /**
     * Validates and orders candidate IP strings (`IPv4`, `IPv6`, or scoped `fe80::...%scope`).
     * Bare IPv6 link-local addresses (`fe80::` without `%scope`) are rejected with
     * `DiagnosticErrorCode.ADDR_IPV6_LINK_LOCAL_NO_SCOPE`.
     */
    fun parseAndOrderCandidates(
        rawCandidates: List<String>,
        port: Int
    ): Pair<List<ResolvedCandidate>, Pair<DiagnosticErrorCode, String>?> {
        if (!ProtocolConstants.isValidPort(port)) {
            return emptyList<ResolvedCandidate>() to (
                DiagnosticErrorCode.ADDR_INVALID_ENDPOINT to
                    "Invalid destination port $port; expected ${ProtocolConstants.MIN_USER_PORT}..${ProtocolConstants.MAX_USER_PORT}."
                )
        }

        if (rawCandidates.isEmpty()) {
            return emptyList<ResolvedCandidate>() to (
                DiagnosticErrorCode.ADDR_NO_USABLE_IP to "No destination IP addresses were provided."
                )
        }

        val resolved = mutableListOf<ResolvedCandidate>()
        var sawUnscopedLlV6 = false
        var sawV6Err = false
        var sawV4Err = false

        for (raw in rawCandidates) {
            val trimmed = raw.trim().removePrefix("[").removeSuffix("]")
            if (trimmed.isEmpty()) continue

            val parsed = parseSingleCandidate(trimmed, port)
            if (parsed.second != null) {
                when (parsed.second) {
                    DiagnosticErrorCode.ADDR_IPV6_LINK_LOCAL_NO_SCOPE -> sawUnscopedLlV6 = true
                    DiagnosticErrorCode.ADDR_IPV6_FAILED -> sawV6Err = true
                    DiagnosticErrorCode.ADDR_IPV4_FAILED -> sawV4Err = true
                    else -> Unit
                }
                continue
            }
            val cand = parsed.first ?: continue
            if (resolved.none { it.raw == cand.raw && it.port == cand.port }) {
                resolved.add(cand)
            }
        }

        val ordered = resolved.sortedBy { it.priority }.take(MAX_CANDIDATE_ATTEMPTS)
        if (ordered.isEmpty()) {
            return when {
                sawUnscopedLlV6 -> emptyList<ResolvedCandidate>() to (
                    DiagnosticErrorCode.ADDR_IPV6_LINK_LOCAL_NO_SCOPE to
                        "Destination only provided an IPv6 link-local address (fe80::) without a network interface scope ID."
                    )
                sawV6Err && !sawV4Err -> emptyList<ResolvedCandidate>() to (
                    DiagnosticErrorCode.ADDR_IPV6_FAILED to "Destination IPv6 address is invalid or unroutable."
                    )
                sawV4Err && !sawV6Err -> emptyList<ResolvedCandidate>() to (
                    DiagnosticErrorCode.ADDR_IPV4_FAILED to "Destination IPv4 address is invalid or unroutable."
                    )
                else -> emptyList<ResolvedCandidate>() to (
                    DiagnosticErrorCode.ADDR_NO_USABLE_IP to "No usable IPv4 or IPv6 address found for this device."
                    )
            }
        }

        return ordered to null
    }

    private fun parseSingleCandidate(
        trimmed: String,
        port: Int
    ): Pair<ResolvedCandidate?, DiagnosticErrorCode?> {
        val isLikelyV6 = ':' in trimmed
        if (!isLikelyV6 && !isValidIpv4Literal(trimmed)) {
            return null to DiagnosticErrorCode.ADDR_IPV4_FAILED
        }
        if (isLikelyV6 && '%' !in trimmed && isIpv6LinkLocalText(trimmed)) {
            return null to DiagnosticErrorCode.ADDR_IPV6_LINK_LOCAL_NO_SCOPE
        }

        val inet = try {
            InetAddress.getByName(trimmed)
        } catch (_: Exception) {
            return null to if (isLikelyV6) DiagnosticErrorCode.ADDR_IPV6_FAILED else DiagnosticErrorCode.ADDR_IPV4_FAILED
        }

        if (inet.isAnyLocalAddress || inet.isMulticastAddress) {
            return null to null
        }

        return when (inet) {
            is Inet4Address -> {
                val b = inet.address
                val isCgnat = (b[0].toInt() and 0xFF) == 100 && (b[1].toInt() and 0xFF) in 64..127
                val prio = when {
                    inet.isLoopbackAddress -> 6
                    inet.isLinkLocalAddress -> 5
                    isCgnat -> 2
                    else -> 0
                }
                ResolvedCandidate(
                    raw = inet.hostAddress ?: trimmed,
                    inetAddress = inet,
                    port = port,
                    addressFamily = "IPv4",
                    priority = prio
                ) to null
            }
            is Inet6Address -> {
                if (inet.isLinkLocalAddress && inet.scopeId == 0 && inet.scopedInterface == null) {
                    return null to DiagnosticErrorCode.ADDR_IPV6_LINK_LOCAL_NO_SCOPE
                }
                val bytes = inet.address
                val isTailscaleUla = (bytes[0].toInt() and 0xFF) == 0xFD &&
                    (bytes[1].toInt() and 0xFF) == 0x7A &&
                    (bytes[2].toInt() and 0xFF) == 0x11 &&
                    (bytes[3].toInt() and 0xFF) == 0x5C
                val prio = when {
                    inet.isLoopbackAddress -> 6
                    inet.isLinkLocalAddress -> 4
                    isTailscaleUla -> 3
                    else -> 1
                }
                ResolvedCandidate(
                    raw = trimmed,
                    inetAddress = inet,
                    port = port,
                    addressFamily = "IPv6",
                    priority = prio
                ) to null
            }
            else -> null to DiagnosticErrorCode.ADDR_NO_USABLE_IP
        }
    }

    private fun isValidIpv4Literal(text: String): Boolean {
        val parts = text.split('.')
        if (parts.size != 4) return false
        return parts.all { p ->
            p.isNotEmpty() && p.all { it.isDigit() } && (p.toIntOrNull() ?: -1) in 0..255
        }
    }

    private fun isIpv6LinkLocalText(text: String): Boolean {
        val lower = text.lowercase(Locale.US)
        return lower.startsWith("fe8") || lower.startsWith("fe9") ||
            lower.startsWith("fea") || lower.startsWith("feb")
    }

    /** Classifies an exception thrown strictly during TCP socket connection. */
    fun classifyTcpException(e: Throwable): DiagnosticErrorCode {
        val msg = (e.message ?: "").lowercase(Locale.US)
        return when {
            e is SocketTimeoutException || "timed out" in msg || "etimedout" in msg ->
                DiagnosticErrorCode.TCP_TIMEOUT
            e is ConnectException && ("enetunreach" in msg || "network is unreachable" in msg) ->
                DiagnosticErrorCode.TCP_NET_UNREACHABLE
            e is ConnectException && ("ehostunreach" in msg || "no route to host" in msg) ->
                DiagnosticErrorCode.TCP_HOST_UNREACHABLE
            e is ConnectException || "econnrefused" in msg || "connection refused" in msg ->
                DiagnosticErrorCode.TCP_REFUSED
            e is NoRouteToHostException || "ehostunreach" in msg || "no route to host" in msg ->
                DiagnosticErrorCode.TCP_HOST_UNREACHABLE
            "enetunreach" in msg || "network is unreachable" in msg ->
                DiagnosticErrorCode.TCP_NET_UNREACHABLE
            "econnreset" in msg || "connection reset" in msg ->
                DiagnosticErrorCode.TCP_RESET
            "econnaborted" in msg || "software caused connection abort" in msg ->
                DiagnosticErrorCode.TCP_ABORTED
            e is SecurityException || "eacces" in msg || "eperm" in msg || "permission denied" in msg ->
                DiagnosticErrorCode.TCP_PERMISSION_DENIED
            e is UnknownHostException ->
                DiagnosticErrorCode.ADDR_NO_USABLE_IP
            e is BindException || e is SocketException ->
                DiagnosticErrorCode.TCP_SOCKET_ERROR
            else -> DiagnosticErrorCode.TCP_SOCKET_ERROR
        }
    }

    /** Classifies an exception thrown strictly during TLS 1.3 handshake (after TCP succeeded). */
    fun classifyTlsException(e: Throwable): DiagnosticErrorCode {
        val msg = collectCauseMessages(e)
        return when {
            "fingerprint" in msg || "mismatch" in msg || "pinned" in msg ->
                DiagnosticErrorCode.TLS_FINGERPRINT_MISMATCH
            e is SocketTimeoutException || "timed out" in msg ->
                DiagnosticErrorCode.TLS_TIMEOUT
            e is CertificateException || "certificate" in msg || "certpath" in msg || "expired" in msg ->
                DiagnosticErrorCode.TLS_CERT_VALIDATION_FAILED
            e is EOFException || "connection closed" in msg || "connection reset" in msg || "eof" in msg ->
                DiagnosticErrorCode.TLS_PEER_DISCONNECTED
            e is SSLHandshakeException || e is SSLException ->
                if ("protocol" in msg || "cipher" in msg || "unsupported" in msg) {
                    DiagnosticErrorCode.TLS_UNSUPPORTED_CONFIG
                } else {
                    DiagnosticErrorCode.TLS_CERT_VALIDATION_FAILED
                }
            else -> DiagnosticErrorCode.TLS_PEER_DISCONNECTED
        }
    }

    /** Maps a Protocol v2 `FerrashErrorCode` + optional detail message into a structured `DiagnosticErrorCode`. */
    fun fromFerrashErrorCode(code: FerrashErrorCode, detailMessage: String? = null): DiagnosticErrorCode {
        val lower = detailMessage.orEmpty().lowercase(Locale.US)
        return when (code) {
            FerrashErrorCode.CONN_REFUSED -> DiagnosticErrorCode.TCP_REFUSED
            FerrashErrorCode.CONN_TIMEOUT -> DiagnosticErrorCode.TCP_TIMEOUT
            FerrashErrorCode.HOST_UNREACHABLE -> DiagnosticErrorCode.TCP_HOST_UNREACHABLE
            FerrashErrorCode.TLS_HANDSHAKE_FAILED -> when {
                "protocol" in lower || "cipher" in lower || "unsupported" in lower ->
                    DiagnosticErrorCode.TLS_UNSUPPORTED_CONFIG
                "timed out" in lower || "timeout" in lower ->
                    DiagnosticErrorCode.TCP_TIMEOUT
                "refused" in lower ->
                    DiagnosticErrorCode.TCP_REFUSED
                "unreachable" in lower ->
                    DiagnosticErrorCode.TCP_HOST_UNREACHABLE
                "fingerprint" in lower || "mismatch" in lower ->
                    DiagnosticErrorCode.TLS_FINGERPRINT_MISMATCH
                "cert" in lower || "expired" in lower ->
                    DiagnosticErrorCode.TLS_CERT_VALIDATION_FAILED
                else -> DiagnosticErrorCode.TLS_PEER_DISCONNECTED
            }
            FerrashErrorCode.FINGERPRINT_MISMATCH -> DiagnosticErrorCode.TLS_FINGERPRINT_MISMATCH
            FerrashErrorCode.CERT_EXPIRED_OR_NOT_YET_VALID -> DiagnosticErrorCode.TLS_CERT_VALIDATION_FAILED
            FerrashErrorCode.AUTH_FAILED, FerrashErrorCode.TRUST_REVOKED -> DiagnosticErrorCode.HS_AUTH_OR_TRUST_FAILED
            FerrashErrorCode.UNSUPPORTED_VERSION -> DiagnosticErrorCode.HS_INVALID_PROTOCOL_VERSION
            FerrashErrorCode.MALFORMED_FRAME -> DiagnosticErrorCode.HS_INVALID_MESSAGE
            FerrashErrorCode.UNEXPECTED_MESSAGE -> DiagnosticErrorCode.HS_UNEXPECTED_MESSAGE
            FerrashErrorCode.RECEIVER_UNAVAILABLE -> DiagnosticErrorCode.TX_RECEIVER_NOT_READY
            FerrashErrorCode.RECEIVER_REJECTED -> DiagnosticErrorCode.TX_REJECTED
            FerrashErrorCode.APPROVAL_TIMEOUT -> DiagnosticErrorCode.HS_TIMEOUT
            FerrashErrorCode.INSUFFICIENT_STORAGE -> DiagnosticErrorCode.TX_INSUFFICIENT_STORAGE
            FerrashErrorCode.INVALID_PATH_OR_FILENAME, FerrashErrorCode.STORAGE_IO_ERROR ->
                DiagnosticErrorCode.TX_FILE_PERMISSION_FAILED
            FerrashErrorCode.DUPLICATE_TRANSFER -> DiagnosticErrorCode.TX_DESTINATION_UNAVAILABLE
            FerrashErrorCode.TRANSFER_INTERRUPTED -> DiagnosticErrorCode.TRANSFER_INTERRUPTED
            FerrashErrorCode.RESUME_EXPIRED -> DiagnosticErrorCode.RESUME_EXPIRED
            FerrashErrorCode.RESUME_TOKEN_INVALID, FerrashErrorCode.RESUME_IN_PROGRESS ->
                DiagnosticErrorCode.RESUME_UNAVAILABLE
            FerrashErrorCode.RESUME_MANIFEST_MISMATCH ->
                if ("source" in lower || "changed" in lower || "size" in lower) {
                    DiagnosticErrorCode.RESUME_SOURCE_CHANGED
                } else {
                    DiagnosticErrorCode.RESUME_UNAVAILABLE
                }
            FerrashErrorCode.RESUME_PREFIX_MISMATCH -> when {
                "missing" in lower || "not found" in lower -> DiagnosticErrorCode.RESUME_PARTIAL_MISSING
                "offset" in lower || "length" in lower || "invalid" in lower -> DiagnosticErrorCode.RESUME_INVALID_OFFSET
                "source" in lower -> DiagnosticErrorCode.RESUME_SOURCE_CHANGED
                else -> DiagnosticErrorCode.RESUME_PARTIAL_CORRUPTED
            }
            else -> DiagnosticErrorCode.TX_DESTINATION_UNAVAILABLE
        }
    }

    fun detectLocalInterfaceInfo(): Pair<String, String>? {
        var fallback: Pair<String, String>? = null
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching
            while (ifaces.hasMoreElements()) {
                val netIf = ifaces.nextElement()
                if (!netIf.isUp || netIf.isLoopback || netIf.isVirtual) continue
                val addrs = netIf.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val ip = addr.hostAddress ?: continue
                        val b = addr.address
                        val isCgnat = (b[0].toInt() and 0xFF) == 100 && (b[1].toInt() and 0xFF) in 64..127
                        if (!isCgnat && netIf.name.startsWith("wlan", ignoreCase = true)) {
                            return netIf.name to ip
                        }
                        if (!isCgnat && fallback == null) {
                            fallback = netIf.name to ip
                        } else if (fallback == null) {
                            fallback = netIf.name to ip
                        }
                    }
                }
            }
        }
        return fallback
    }

    /**
     * Opens TCP (with IPv6->IPv4 candidate fallback and bounded retries), establishes TLS 1.3
     * (never misclassifying TLS errors as TCP!), and completes Ferrash v2/v1 handshake.
     */
    suspend fun connectAndHandshakeWithDiagnostics(
        rawCandidates: List<String>,
        port: Int,
        local: LocalIdentity,
        isManual: Boolean,
        deviceIdHint: String?,
        deviceNameHint: String?,
        expectedFingerprint: String?,
        clientIdentity: TlsIdentity?,
        lang: AppLanguage
    ): Pair<Result<Device>, ConnectionDiagnostic> = withContext(Dispatchers.IO) {
        val connId = "conn-${UUID.randomUUID().toString().take(8)}"
        val startedAt = System.currentTimeMillis()
        val localIface = detectLocalInterfaceInfo()

        var tech = TechnicalDiagnosticDetails(
            destinationPort = port,
            localInterface = localIface?.first,
            localIp = localIface?.second
        )

        // Stage 1: Address Resolution & Ordering
        val (candidates, addrErr) = parseAndOrderCandidates(rawCandidates, port)
        if (addrErr != null) {
            val (code, detail) = addrErr
            tech = tech.copy(elapsedMs = System.currentTimeMillis() - startedAt)
            logStage(connId, deviceIdHint, code.stage, null, port, tech.elapsedMs, false, code)
            val diag = buildDiagnostic(lang, connId, deviceIdHint, deviceNameHint, code, tech, detail)
            return@withContext Result.failure<Device>(ConnectionDiagnosticException(diag)) to diag
        }

        // Stage 2: TCP Connection across ordered candidates
        val attempted = mutableListOf<String>()
        var connectedSocket: Socket? = null
        var activeCandidate: ResolvedCandidate? = null
        var lastTcpFailure: Triple<DiagnosticErrorCode, String, ResolvedCandidate>? = null

        for (cand in candidates) {
            attempted.add("${cand.raw} (${cand.addressFamily})")
            tech = tech.copy(
                destinationIp = cand.raw,
                addressFamily = cand.addressFamily,
                attemptedCandidates = attempted.toList()
            )
            var attempt = 0
            while (true) {
                val attemptStart = System.currentTimeMillis()
                val rawSock = Socket()
                try {
                    rawSock.connect(InetSocketAddress(cand.inetAddress, port), FerrashConnection.CONNECT_TIMEOUT_MS)
                    rawSock.tcpNoDelay = true
                    rawSock.soTimeout = FerrashConnection.HANDSHAKE_TIMEOUT_MS
                    logStage(
                        connId,
                        deviceIdHint,
                        DiagnosticStage.TCP_CONNECTION,
                        cand.raw,
                        port,
                        System.currentTimeMillis() - attemptStart,
                        true,
                        DiagnosticErrorCode.OK
                    )
                    connectedSocket = rawSock
                    activeCandidate = cand
                    break
                } catch (e: Exception) {
                    runCatching { rawSock.close() }
                    val code = classifyTcpException(e)
                    val elapsed = System.currentTimeMillis() - attemptStart
                    logStage(connId, deviceIdHint, DiagnosticStage.TCP_CONNECTION, cand.raw, port, elapsed, false, code)
                    val detail = "TCP connect to ${cand.raw}:$port failed: ${e.javaClass.simpleName}: ${e.message}"
                    val backoff = code.autoRetryBackoffMs
                    if (candidates.size == 1 && attempt < MAX_TRANSIENT_RETRIES && backoff != null) {
                        attempt++
                        delay(backoff)
                        continue
                    }
                    lastTcpFailure = Triple(code, detail, cand)
                    break
                }
            }
            if (connectedSocket != null) break
        }

        val tcpSock = connectedSocket
        val activeCand = activeCandidate
        if (tcpSock == null || activeCand == null) {
            val (code, detail, failedCand) = lastTcpFailure ?: Triple(
                DiagnosticErrorCode.TCP_SOCKET_ERROR,
                "No reachable candidate address succeeded.",
                candidates.first()
            )
            tech = tech.copy(
                destinationIp = failedCand.raw,
                addressFamily = failedCand.addressFamily,
                elapsedMs = System.currentTimeMillis() - startedAt
            )
            val diag = buildDiagnostic(lang, connId, deviceIdHint, deviceNameHint, code, tech, detail)
            return@withContext Result.failure<Device>(ConnectionDiagnosticException(diag)) to diag
        }

        // Stage 3: TLS 1.3 Handshake (TCP is established -> NEVER classify as TCP!)
        val tlsStart = System.currentTimeMillis()
        val tlsConn = try {
            FerrashTls.upgradeSocketToTls(
                rawSocket = tcpSock,
                port = port,
                expectedFingerprint = expectedFingerprint,
                clientIdentity = clientIdentity,
                alpnProtocols = arrayOf(ProtocolV2Constants.ALPN_V2, ProtocolV2Constants.ALPN_V1)
            ).also {
                logStage(
                    connId,
                    deviceIdHint,
                    DiagnosticStage.TLS_HANDSHAKE,
                    activeCand.raw,
                    port,
                    System.currentTimeMillis() - tlsStart,
                    true,
                    DiagnosticErrorCode.OK
                )
            }
        } catch (e: Exception) {
            runCatching { tcpSock.close() }
            val code = classifyTlsException(e)
            val elapsedTls = System.currentTimeMillis() - tlsStart
            logStage(connId, deviceIdHint, DiagnosticStage.TLS_HANDSHAKE, activeCand.raw, port, elapsedTls, false, code)
            tech = tech.copy(elapsedMs = System.currentTimeMillis() - startedAt)
            val diag = buildDiagnostic(
                lang,
                connId,
                deviceIdHint,
                deviceNameHint,
                code,
                tech,
                "TLS 1.3 handshake failed with ${activeCand.raw}:$port: ${e.javaClass.simpleName}: ${e.message}"
            )
            return@withContext Result.failure<Device>(ConnectionDiagnosticException(diag)) to diag
        }

        // Stage 4: Application Handshake (v2 or v1 over established TLS socket)
        val hsStart = System.currentTimeMillis()
        try {
            val device = V2TransferEngine.completeHandshakeOnEstablishedTls(
                tlsConn = tlsConn,
                host = activeCand.raw,
                candidateIps = candidates.map { it.raw },
                port = port,
                local = local,
                isManual = isManual
            )
            val elapsedTotal = System.currentTimeMillis() - startedAt
            tech = tech.copy(
                protocolVersion = device.protocolVersion,
                elapsedMs = elapsedTotal
            )
            logStage(connId, device.id, DiagnosticStage.READY, activeCand.raw, port, elapsedTotal, true, DiagnosticErrorCode.OK)
            val okDiag = buildDiagnostic(
                lang = lang,
                connectionId = connId,
                deviceId = device.id,
                deviceName = device.name,
                errorCode = DiagnosticErrorCode.OK,
                technical = tech,
                rawTechnicalError = ""
            )
            Result.success(device) to okDiag
        } catch (e: Exception) {
            runCatching { FerrashTls.closeGracefully(tlsConn.socket) }
            val code = when (e) {
                is FerrashProtocolV2Exception -> fromFerrashErrorCode(e.errorCode)
                is SocketTimeoutException -> DiagnosticErrorCode.HS_TIMEOUT
                is EOFException -> DiagnosticErrorCode.HS_PEER_CLOSED
                is ProtocolException -> DiagnosticErrorCode.HS_INVALID_MESSAGE
                else -> {
                    val m = (e.message ?: "").lowercase(Locale.US)
                    when {
                        "version" in m || "kompatibel" in m || "compatible" in m ->
                            DiagnosticErrorCode.HS_INVALID_PROTOCOL_VERSION
                        "own" in m || "perangkat ini sendiri" in m || "trust" in m || "auth" in m ->
                            DiagnosticErrorCode.HS_AUTH_OR_TRUST_FAILED
                        "unexpected" in m -> DiagnosticErrorCode.HS_UNEXPECTED_MESSAGE
                        "timed out" in m -> DiagnosticErrorCode.HS_TIMEOUT
                        else -> DiagnosticErrorCode.HS_PEER_CLOSED
                    }
                }
            }
            val elapsedHs = System.currentTimeMillis() - hsStart
            logStage(connId, deviceIdHint, code.stage, activeCand.raw, port, elapsedHs, false, code)
            tech = tech.copy(elapsedMs = System.currentTimeMillis() - startedAt)
            val diag = buildDiagnostic(
                lang,
                connId,
                deviceIdHint,
                deviceNameHint,
                code,
                tech,
                e.message ?: e.javaClass.simpleName
            )
            Result.failure<Device>(ConnectionDiagnosticException(diag)) to diag
        }
    }

    /**
     * Safe, read-only `Run Diagnostics` probe checking:
     * 1. Local interface availability
     * 2. Destination address validity & candidate ordering
     * 3. TCP port reachability (with IPv6->IPv4 fallback)
     * 4. TLS 1.3 & Ferrash application handshake readiness
     */
    suspend fun runReadOnlyDiagnostics(
        rawCandidates: List<String>,
        port: Int,
        deviceIdHint: String?,
        deviceNameHint: String?,
        advertisedReady: Boolean?,
        expectedFingerprint: String?,
        local: LocalIdentity,
        clientIdentity: TlsIdentity?,
        lang: AppLanguage
    ): ConnectionDiagnostic = withContext(Dispatchers.IO) {
        val connId = "diag-${UUID.randomUUID().toString().take(8)}"
        val startedAt = System.currentTimeMillis()
        val idLang = lang == AppLanguage.INDONESIAN
        val checks = mutableListOf<DiagnosticCheckItem>()

        val localIface = detectLocalInterfaceInfo()
        var tech = TechnicalDiagnosticDetails(
            destinationPort = port,
            localInterface = localIface?.first,
            localIp = localIface?.second
        )

        if (localIface != null) {
            checks.add(
                DiagnosticCheckItem(
                    stage = DiagnosticStage.DISCOVERY,
                    label = if (idLang) "Antarmuka jaringan lokal" else "Local network interface",
                    passed = true,
                    detail = "${localIface.first} (${localIface.second})",
                    errorCode = DiagnosticErrorCode.OK
                )
            )
        } else {
            checks.add(
                DiagnosticCheckItem(
                    stage = DiagnosticStage.DISCOVERY,
                    label = if (idLang) "Antarmuka jaringan lokal" else "Local network interface",
                    passed = false,
                    detail = if (idLang) "Tidak ada antarmuka Wi-Fi aktif." else "No active Wi-Fi interface detected.",
                    errorCode = DiagnosticErrorCode.TCP_NET_UNREACHABLE
                )
            )
        }

        if (rawCandidates.isEmpty()) {
            checks.add(
                DiagnosticCheckItem(
                    stage = DiagnosticStage.DISCOVERY,
                    label = if (idLang) "Penemuan perangkat" else "Device discovery",
                    passed = false,
                    detail = if (idLang) "Perangkat belum ditemukan di jaringan lokal." else "Device not discovered on the local network.",
                    errorCode = DiagnosticErrorCode.DISC_NOT_FOUND
                )
            )
            tech = tech.copy(elapsedMs = System.currentTimeMillis() - startedAt)
            return@withContext buildDiagnostic(
                lang, connId, deviceIdHint, deviceNameHint,
                DiagnosticErrorCode.DISC_NOT_FOUND, tech,
                "No target device or IP address available to probe.", checks
            )
        }

        val (ordered, addrErr) = parseAndOrderCandidates(rawCandidates, port)
        if (addrErr != null) {
            val (code, detail) = addrErr
            checks.add(
                DiagnosticCheckItem(
                    stage = DiagnosticStage.ADDRESS_RESOLUTION,
                    label = if (idLang) "Validasi alamat tujuan" else "Destination address validation",
                    passed = false,
                    detail = detail,
                    errorCode = code
                )
            )
            tech = tech.copy(elapsedMs = System.currentTimeMillis() - startedAt)
            return@withContext buildDiagnostic(lang, connId, deviceIdHint, deviceNameHint, code, tech, detail, checks)
        }

        checks.add(
            DiagnosticCheckItem(
                stage = DiagnosticStage.ADDRESS_RESOLUTION,
                label = if (idLang) "Validasi alamat tujuan" else "Destination address validation",
                passed = true,
                detail = ordered.joinToString(", ") { "${it.raw} (${it.addressFamily})" },
                errorCode = DiagnosticErrorCode.OK
            )
        )

        val (result, diag) = connectAndHandshakeWithDiagnostics(
            rawCandidates = ordered.map { it.raw },
            port = port,
            local = local,
            isManual = true,
            deviceIdHint = deviceIdHint,
            deviceNameHint = deviceNameHint,
            expectedFingerprint = expectedFingerprint,
            clientIdentity = clientIdentity,
            lang = lang
        )

        val dev = result.getOrNull()
        if (dev != null) {
            checks.add(
                DiagnosticCheckItem(
                    stage = DiagnosticStage.TCP_CONNECTION,
                    label = if (idLang) "Keterjangkauan port TCP" else "TCP port reachability",
                    passed = true,
                    detail = "${dev.ipAddress}:${dev.port}",
                    errorCode = DiagnosticErrorCode.OK
                )
            )
            checks.add(
                DiagnosticCheckItem(
                    stage = DiagnosticStage.TLS_HANDSHAKE,
                    label = if (idLang) "Keamanan TLS 1.3" else "TLS 1.3 security handshake",
                    passed = true,
                    detail = if (idLang) "Sertifikat peer terverifikasi." else "Peer certificate verified.",
                    errorCode = DiagnosticErrorCode.OK
                )
            )
            checks.add(
                DiagnosticCheckItem(
                    stage = DiagnosticStage.APPLICATION_HANDSHAKE,
                    label = if (idLang) "Handshake aplikasi Ferrash" else "Ferrash handshake",
                    passed = true,
                    detail = "${dev.name} (v${dev.protocolVersion})",
                    errorCode = DiagnosticErrorCode.OK
                )
            )
            if (advertisedReady == false) {
                checks.add(
                    DiagnosticCheckItem(
                        stage = DiagnosticStage.TRANSFER_INITIALIZATION,
                        label = if (idLang) "Kesiapan penerima" else "Receiver readiness",
                        passed = false,
                        detail = if (idLang) "Perangkat tujuan sedang menjeda penerimaan." else "Receiver is currently paused.",
                        errorCode = DiagnosticErrorCode.TX_RECEIVER_NOT_READY
                    )
                )
                return@withContext buildDiagnostic(
                    lang, diag.connectionId, dev.id, dev.name,
                    DiagnosticErrorCode.TX_RECEIVER_NOT_READY, diag.technical,
                    "Peer advertised ready=0 in discovery metadata.", checks
                )
            }
            checks.add(
                DiagnosticCheckItem(
                    stage = DiagnosticStage.TRANSFER_INITIALIZATION,
                    label = if (idLang) "Kesiapan penerima" else "Receiver readiness",
                    passed = true,
                    detail = if (idLang) "Siap menerima file" else "Ready to receive",
                    errorCode = DiagnosticErrorCode.OK
                )
            )
            diag.copy(checks = checks)
        } else {
            if (diag.stage.stepIndex > DiagnosticStage.TCP_CONNECTION.stepIndex) {
                checks.add(
                    DiagnosticCheckItem(
                        stage = DiagnosticStage.TCP_CONNECTION,
                        label = if (idLang) "Keterjangkauan port TCP" else "TCP port reachability",
                        passed = true,
                        detail = "${diag.technical.destinationIp ?: "-"}:$port",
                        errorCode = DiagnosticErrorCode.OK
                    )
                )
            }
            if (diag.stage.stepIndex > DiagnosticStage.TLS_HANDSHAKE.stepIndex) {
                checks.add(
                    DiagnosticCheckItem(
                        stage = DiagnosticStage.TLS_HANDSHAKE,
                        label = if (idLang) "Keamanan TLS 1.3" else "TLS 1.3 security handshake",
                        passed = true,
                        detail = if (idLang) "Terverifikasi" else "Verified",
                        errorCode = DiagnosticErrorCode.OK
                    )
                )
            }
            checks.add(
                DiagnosticCheckItem(
                    stage = diag.stage,
                    label = diag.title,
                    passed = false,
                    detail = diag.description,
                    errorCode = diag.errorCode
                )
            )
            diag.copy(checks = checks)
        }
    }

    private fun logStage(
        connId: String,
        deviceId: String?,
        stage: DiagnosticStage,
        ip: String?,
        port: Int,
        elapsedMs: Long,
        ok: Boolean,
        code: DiagnosticErrorCode
    ) {
        FerrashDiagLog.log(
            "ConnDiag",
            if (ok) "stage_ok" else "stage_failed",
            "conn_id" to connId,
            "device_id" to (deviceId ?: "unknown"),
            "stage" to stage.code,
            "ip" to (ip ?: "-"),
            "port" to port.toString(),
            "elapsed_ms" to elapsedMs.toString(),
            "ok" to ok.toString(),
            "code" to code.code
        )
    }

    private fun collectCauseMessages(e: Throwable): String {
        val sb = StringBuilder()
        var cur: Throwable? = e
        var depth = 0
        while (cur != null && depth < 6) {
            sb.append(cur.javaClass.simpleName).append(": ").append(cur.message.orEmpty()).append(' ')
            cur = cur.cause
            depth++
        }
        return sb.toString().lowercase(Locale.US)
    }

    private fun sanitizeTechnicalDetail(raw: String): String {
        val trimmed = raw.trim()
        if ("BEGIN PRIVATE KEY" in trimmed || "BEGIN CERTIFICATE" in trimmed) {
            return "<REDACTED_CRYPTO_MATERIAL>"
        }
        return trimmed.take(280)
    }

    fun localizedCopy(lang: AppLanguage, code: DiagnosticErrorCode): Triple<String, String, String> {
        val id = lang == AppLanguage.INDONESIAN
        return when (code) {
            DiagnosticErrorCode.OK -> if (id) Triple(
                "Koneksi siap",
                "Perangkat tujuan terjangkau dan terverifikasi aman.",
                "Anda dapat langsung mengirim file."
            ) else Triple(
                "Connection ready",
                "The target device is reachable and securely verified.",
                "You can start sending files now."
            )
            DiagnosticErrorCode.DISC_NOT_FOUND -> if (id) Triple(
                "Perangkat belum ditemukan",
                "Perangkat tujuan tidak terdeteksi melalui penemuan jaringan lokal (mDNS).",
                "Pastikan Ferrash terbuka di perangkat tujuan pada Wi-Fi yang sama, atau gunakan Sambungkan manual."
            ) else Triple(
                "Device not found",
                "The target device was not discovered on the local network (mDNS).",
                "Open Ferrash on the other device on the same Wi-Fi, or use Connect manually."
            )
            DiagnosticErrorCode.DISC_TIMEOUT -> if (id) Triple(
                "Pencarian perangkat habis waktu",
                "Pemindaian mDNS tidak menerima balasan dari perangkat tujuan tepat waktu.",
                "Segarkan daftar perangkat atau masukkan alamat IP secara manual."
            ) else Triple(
                "Discovery timed out",
                "Local mDNS discovery did not receive a reply in time.",
                "Refresh nearby devices or connect manually by IP address."
            )
            DiagnosticErrorCode.DISC_INVALID_RECORD -> if (id) Triple(
                "Data penemuan tidak valid",
                "Perangkat mengirimkan metadata penemuan yang tidak lengkap.",
                "Perbarui Ferrash di kedua perangkat atau sambungkan secara manual."
            ) else Triple(
                "Invalid discovery record",
                "The peer advertised incomplete or malformed discovery metadata.",
                "Update Ferrash on both devices or connect manually."
            )
            DiagnosticErrorCode.DISC_DEVICE_UNAVAILABLE -> if (id) Triple(
                "Perangkat tidak tersedia",
                "Perangkat terdeteksi tetapi sedang menjeda penerimaan atau baru keluar dari jaringan.",
                "Aktifkan kembali penerimaan file pada perangkat tujuan lalu coba lagi."
            ) else Triple(
                "Device unavailable",
                "The device was discovered but is currently paused or leaving the network.",
                "Resume receiving on the target device and try again."
            )
            DiagnosticErrorCode.DISC_REGISTER_FAILED -> if (id) Triple(
                "Gagal mendaftarkan layanan lokal",
                "Layanan mDNS gagal mengiklankan perangkat ini ke jaringan lokal.",
                "Periksa koneksi Wi-Fi Anda lalu muat ulang pencarian perangkat."
            ) else Triple(
                "Discovery registration failed",
                "Local mDNS failed to advertise this device on the network.",
                "Check your Wi-Fi connection and refresh discovery."
            )
            DiagnosticErrorCode.ADDR_NO_USABLE_IP -> if (id) Triple(
                "Tidak ada alamat IP yang dapat digunakan",
                "Perangkat tujuan tidak memiliki alamat IPv4 atau IPv6 lokal yang valid.",
                "Pastikan perangkat tujuan tersambung ke Wi-Fi, atau masukkan IP secara manual."
            ) else Triple(
                "No usable IP address",
                "The target device has no valid routable IPv4 or IPv6 address.",
                "Make sure the target device is connected to Wi-Fi, or enter its IP manually."
            )
            DiagnosticErrorCode.ADDR_IPV4_FAILED -> if (id) Triple(
                "Alamat IPv4 tidak valid",
                "Format alamat IPv4 tujuan tidak dapat diproses.",
                "Periksa kembali alamat IPv4 yang ditampilkan di layar perangkat tujuan."
            ) else Triple(
                "Invalid IPv4 address",
                "The destination IPv4 address could not be parsed or resolved.",
                "Verify the IPv4 address displayed on the target device."
            )
            DiagnosticErrorCode.ADDR_IPV6_FAILED -> if (id) Triple(
                "Alamat IPv6 tidak valid",
                "Format alamat IPv6 tujuan tidak dapat diproses atau dirutekan.",
                "Gunakan alamat IPv4 perangkat tujuan untuk koneksi yang lebih stabil."
            ) else Triple(
                "Invalid IPv6 address",
                "The destination IPv6 address could not be parsed or routed.",
                "Use the target device's IPv4 address instead."
            )
            DiagnosticErrorCode.ADDR_IPV6_LINK_LOCAL_NO_SCOPE -> if (id) Triple(
                "IPv6 link-local tanpa identitas antarmuka",
                "Alamat fe80:: membutuhkan ID antarmuka jaringan agar dapat dihubungi.",
                "Gunakan alamat IPv4 perangkat tujuan (misalnya 192.168.x.x) atau segarkan penemuan."
            ) else Triple(
                "IPv6 link-local missing scope ID",
                "A fe80:: address cannot be dialed without a network interface scope identifier.",
                "Use the device's IPv4 address (e.g., 192.168.x.x) or refresh discovery."
            )
            DiagnosticErrorCode.ADDR_INVALID_ENDPOINT -> if (id) Triple(
                "Alamat atau port tidak valid",
                "Port tujuan harus berada di rentang 1024–65535 dengan alamat IP yang sah.",
                "Periksa kembali IP dan port pada pengaturan perangkat tujuan."
            ) else Triple(
                "Invalid address or port",
                "The destination port must be between 1024 and 65535 with a valid IP.",
                "Check the IP address and port in the target device's Settings."
            )
            DiagnosticErrorCode.TCP_TIMEOUT -> if (id) Triple(
                "Koneksi TCP habis waktu",
                "Tidak ada respons TCP dari perangkat tujuan. Paket mungkin diblokir firewall atau perangkat sedang tidur.",
                "Pastikan Ferrash terbuka di perangkat tujuan dan port diizinkan oleh Firewall."
            ) else Triple(
                "TCP connection timed out",
                "No TCP response arrived from the target device. A firewall or sleeping device may be dropping packets.",
                "Keep Ferrash open on the target device and allow its port through the firewall."
            )
            DiagnosticErrorCode.TCP_REFUSED -> if (id) Triple(
                "Koneksi ditolak perangkat tujuan",
                "Perangkat tujuan terjangkau di jaringan, tetapi Ferrash tidak sedang mendengar di port tersebut.",
                "Buka Ferrash pada perangkat tujuan dan pastikan port yang digunakan sama."
            ) else Triple(
                "Connection refused",
                "The target device is reachable, but Ferrash is not listening on that port.",
                "Open Ferrash on the target device and verify both use the same port."
            )
            DiagnosticErrorCode.TCP_NET_UNREACHABLE -> if (id) Triple(
                "Jaringan tidak terjangkau",
                "Tidak ada rute jaringan lokal dari perangkat ini menuju subnet tujuan.",
                "Pastikan Wi-Fi aktif dan tidak terisolasi oleh VPN atau jaringan berbeda."
            ) else Triple(
                "Network unreachable",
                "There is no local network route from this device to the destination subnet.",
                "Ensure Wi-Fi is connected and not isolated by a VPN or different network."
            )
            DiagnosticErrorCode.TCP_HOST_UNREACHABLE -> if (id) Triple(
                "Perangkat tujuan tidak terjangkau",
                "Router/jaringan lokal tidak menemukan rute menuju alamat IP tujuan.",
                "Pastikan kedua perangkat berada di Wi-Fi yang sama tanpa AP isolation."
            ) else Triple(
                "Host unreachable",
                "The local network cannot route traffic to the target IP address.",
                "Confirm both devices share the same Wi-Fi network without client/AP isolation."
            )
            DiagnosticErrorCode.TCP_RESET -> if (id) Triple(
                "Koneksi diputus paksa (reset)",
                "Perangkat tujuan atau firewall memutus koneksi TCP secara tiba-tiba.",
                "Coba hubungkan ulang dan pastikan Ferrash tetap aktif di perangkat tujuan."
            ) else Triple(
                "Connection reset",
                "The remote peer or a firewall forcibly reset the TCP connection.",
                "Try connecting again and verify Ferrash is still active on the target device."
            )
            DiagnosticErrorCode.TCP_ABORTED -> if (id) Triple(
                "Koneksi lokal terputus",
                "Koneksi TCP dibatalkan oleh sistem lokal saat berpindah jaringan atau Wi-Fi terputus.",
                "Periksa kestabilan koneksi Wi-Fi lalu coba lagi."
            ) else Triple(
                "Connection aborted",
                "The local system aborted the TCP connection, often due to a Wi-Fi change.",
                "Check Wi-Fi stability and try again."
            )
            DiagnosticErrorCode.TCP_PERMISSION_DENIED -> if (id) Triple(
                "Akses jaringan diblokir sistem",
                "Sistem operasi memblokir pembukaan koneksi TCP ke alamat tujuan.",
                "Periksa izin jaringan aplikasi atau profil VPN/firewall perangkat."
            ) else Triple(
                "Network access blocked",
                "The OS denied permission to open the TCP connection.",
                "Check app network permissions or active VPN/firewall rules."
            )
            DiagnosticErrorCode.TCP_SOCKET_ERROR -> if (id) Triple(
                "Gagal membuka soket jaringan",
                "Terjadi kesalahan soket jaringan tingkat sistem saat memulai koneksi TCP.",
                "Periksa status Wi-Fi Anda lalu coba lagi."
            ) else Triple(
                "Socket error",
                "An OS-level socket error occurred while opening the TCP connection.",
                "Check your Wi-Fi status and try again."
            )
            DiagnosticErrorCode.TLS_TIMEOUT -> if (id) Triple(
                "Negosiasi keamanan TLS habis waktu",
                "Koneksi TCP tersambung, tetapi perangkat tujuan tidak menyelesaikan jabat tangan TLS 1.3.",
                "Pastikan perangkat tujuan menjalankan Ferrash dan tidak membeku di latar belakang."
            ) else Triple(
                "TLS handshake timed out",
                "TCP connected, but the peer did not complete the TLS 1.3 handshake in time.",
                "Ensure Ferrash is active on the target device and try again."
            )
            DiagnosticErrorCode.TLS_CERT_VALIDATION_FAILED -> if (id) Triple(
                "Validasi sertifikat TLS gagal",
                "Koneksi TCP berhasil, tetapi sertifikat keamanan perangkat tujuan tidak valid.",
                "Mulai ulang Ferrash pada perangkat tujuan atau pasangkan ulang perangkat."
            ) else Triple(
                "Certificate validation failed",
                "TCP connected, but the peer's TLS certificate failed validation.",
                "Restart Ferrash on the target device or re-pair the device."
            )
            DiagnosticErrorCode.TLS_FINGERPRINT_MISMATCH -> if (id) Triple(
                "Identitas sertifikat tidak cocok",
                "Fingerprint TLS perangkat ini berbeda dari yang tersimpan di Perangkat Tepercaya.",
                "Jangan lanjutkan jika tidak yakin. Hapus perangkat lama di Pengaturan lalu pasangkan ulang lewat QR."
            ) else Triple(
                "Certificate fingerprint mismatch",
                "The peer's TLS fingerprint does not match the pinned Trusted Device record.",
                "Do not proceed unless Ferrash was reinstalled on that device. Revoke trust in Settings and re-pair via QR."
            )
            DiagnosticErrorCode.TLS_UNSUPPORTED_CONFIG -> if (id) Triple(
                "Konfigurasi TLS 1.3 tidak didukung",
                "Koneksi TCP berhasil, tetapi kedua perangkat gagal menyepakati parameter TLS 1.3.",
                "Perbarui Ferrash ke versi terbaru pada kedua perangkat."
            ) else Triple(
                "Unsupported TLS configuration",
                "TCP connected, but TLS 1.3 negotiation could not agree on security parameters.",
                "Update Ferrash to the latest version on both devices."
            )
            DiagnosticErrorCode.TLS_PEER_DISCONNECTED -> if (id) Triple(
                "Terputus saat negosiasi TLS",
                "Koneksi TCP tersambung, tetapi perangkat tujuan menutup sambungan saat jabat tangan TLS 1.3.",
                "Buka kembali Ferrash di perangkat tujuan lalu coba lagi."
            ) else Triple(
                "Disconnected during TLS handshake",
                "TCP connected, but the peer closed the connection during TLS 1.3 negotiation.",
                "Bring Ferrash to the foreground on the target device and try again."
            )
            DiagnosticErrorCode.HS_INVALID_PROTOCOL_VERSION -> if (id) Triple(
                "Versi protokol tidak kompatibel",
                "TLS 1.3 berhasil, tetapi versi protokol Ferrash pada perangkat tujuan tidak cocok.",
                "Perbarui Ferrash di Windows dan Android ke versi yang sama."
            ) else Triple(
                "Incompatible protocol version",
                "TLS 1.3 succeeded, but the peer runs an incompatible Ferrash protocol version.",
                "Update Ferrash on both Windows and Android to the latest version."
            )
            DiagnosticErrorCode.HS_INVALID_MESSAGE -> if (id) Triple(
                "Pesan handshake tidak valid",
                "Perangkat tujuan mengirim respons yang tidak sesuai format protokol Ferrash.",
                "Pastikan port tersebut benar-benar digunakan oleh Ferrash, bukan aplikasi lain."
            ) else Triple(
                "Invalid handshake message",
                "The peer sent a malformed response that does not match Ferrash's protocol.",
                "Verify that Ferrash — not another service — is listening on that port."
            )
            DiagnosticErrorCode.HS_UNEXPECTED_MESSAGE -> if (id) Triple(
                "Respons protokol tidak terduga",
                "Perangkat tujuan membalas dengan tipe pesan yang tidak sesuai tahap handshake.",
                "Coba sambungkan ulang atau perbarui aplikasi di kedua perangkat."
            ) else Triple(
                "Unexpected protocol message",
                "The peer replied with an unexpected message type during handshake.",
                "Reconnect or update Ferrash on both devices."
            )
            DiagnosticErrorCode.HS_TIMEOUT -> if (id) Triple(
                "Handshake aplikasi habis waktu",
                "Koneksi aman TLS 1.3 aktif, tetapi aplikasi tujuan tidak membalas pesan identitas.",
                "Pastikan Ferrash di perangkat tujuan tidak sedang sibuk atau terjeda."
            ) else Triple(
                "Handshake timed out",
                "TLS 1.3 connected, but the peer did not reply to the Ferrash identity handshake.",
                "Ensure Ferrash on the target device is responsive and try again."
            )
            DiagnosticErrorCode.HS_PEER_CLOSED -> if (id) Triple(
                "Koneksi ditutup oleh perangkat tujuan",
                "Perangkat tujuan menutup koneksi sebelum handshake selesai.",
                "Coba hubungkan ulang setelah memastikan Ferrash tetap terbuka."
            ) else Triple(
                "Peer closed connection",
                "The remote device closed the connection before the handshake completed.",
                "Keep Ferrash open on the target device and try again."
            )
            DiagnosticErrorCode.HS_AUTH_OR_TRUST_FAILED -> if (id) Triple(
                "Autentikasi perangkat gagal",
                "Identitas perangkat ditolak atau kepercayaan telah dicabut.",
                "Pasangkan ulang perangkat melalui kode QR di Pengaturan."
            ) else Triple(
                "Authentication or trust failed",
                "Device authentication was rejected or trust was revoked.",
                "Re-pair the device using QR pairing in Settings."
            )
            DiagnosticErrorCode.TX_RECEIVER_NOT_READY -> if (id) Triple(
                "Penerima sedang menjeda",
                "Perangkat tujuan terjangkau dan terhubung, tetapi penerimaan file sedang dijeda.",
                "Tekan 'Lanjutkan menerima' di perangkat tujuan lalu kirim ulang."
            ) else Triple(
                "Receiver not ready",
                "The target device is reachable, but receiving is currently paused.",
                "Resume receiving on the target device and send again."
            )
            DiagnosticErrorCode.TX_REJECTED -> if (id) Triple(
                "Transfer ditolak penerima",
                "Pengguna di perangkat tujuan menolak permintaan transfer file ini.",
                "Konfirmasi dengan penerima sebelum mengirim ulang."
            ) else Triple(
                "Transfer rejected",
                "The user on the target device declined this transfer request.",
                "Check with the recipient before sending again."
            )
            DiagnosticErrorCode.TX_DESTINATION_UNAVAILABLE -> if (id) Triple(
                "Tujuan sedang tidak dapat menerima",
                "Penerima sedang mencapai batas transfer aktif atau folder tujuan tidak tersedia.",
                "Tunggu transfer lain selesai atau periksa folder simpan di perangkat tujuan."
            ) else Triple(
                "Destination unavailable",
                "The receiver reached its transfer limit or its storage destination is unavailable.",
                "Wait for active transfers to finish or check the receive folder on the target device."
            )
            DiagnosticErrorCode.TX_INSUFFICIENT_STORAGE -> if (id) Triple(
                "Ruang penyimpanan tidak cukup",
                "Perangkat tujuan melaporkan ruang kosong tidak cukup untuk menyimpan file ini.",
                "Kosongkan ruang penyimpanan di perangkat tujuan lalu kirim ulang."
            ) else Triple(
                "Insufficient storage",
                "The target device does not have enough free storage space for these files.",
                "Free up storage space on the target device and try again."
            )
            DiagnosticErrorCode.TX_FILE_PERMISSION_FAILED -> if (id) Triple(
                "Gagal mengakses file atau penyimpanan",
                "Akses baca file sumber atau tulis folder penyimpanan tujuan ditolak.",
                "Periksa izin folder penyimpanan di Pengaturan lalu pilih ulang file."
            ) else Triple(
                "File permission failure",
                "Reading the source file or writing to the destination folder was denied.",
                "Check storage permissions in Settings and re-select the files."
            )
            DiagnosticErrorCode.TRANSFER_INTERRUPTED -> if (id) Triple(
                "Transfer terputus",
                "Koneksi terputus saat file sedang dikirim. Progres yang terverifikasi disimpan.",
                "Tekan 'Lanjutkan' untuk meneruskan dari bagian terakhir tanpa mengirim ulang dari awal."
            ) else Triple(
                "Transfer interrupted",
                "The connection dropped mid-transfer. Verified progress has been saved.",
                "Select 'Resume' to continue from the last verified offset without restarting."
            )
            DiagnosticErrorCode.RESUME_UNAVAILABLE -> if (id) Triple(
                "Lanjutkan tidak tersedia",
                "Perangkat tujuan tidak memiliki sesi resume yang cocok atau tidak mendukung protokol resume v2.",
                "Gunakan 'Ulangi dari awal' untuk mengirim file dari awal."
            ) else Triple(
                "Resume unavailable",
                "The receiver has no matching resume session or does not support v2 resume.",
                "Choose 'Retry from beginning' to send the file from the start."
            )
            DiagnosticErrorCode.RESUME_SOURCE_CHANGED -> if (id) Triple(
                "File sumber telah berubah",
                "Ukuran atau isi file sumber berbeda dari saat transfer pertama dimulai.",
                "Gunakan 'Ulangi dari awal' untuk mengirim versi file terbaru secara utuh."
            ) else Triple(
                "Source file changed",
                "The source file size or contents changed since the transfer started.",
                "Choose 'Retry from beginning' to send the current version of the file."
            )
            DiagnosticErrorCode.RESUME_PARTIAL_MISSING -> if (id) Triple(
                "File parsial tidak ditemukan",
                "File sementara (.part) di perangkat penerima sudah dihapus atau dipindahkan.",
                "Gunakan 'Ulangi dari awal' untuk mengirim file secara lengkap."
            ) else Triple(
                "Partial file missing",
                "The temporary partial file (.part) on the receiver is missing.",
                "Choose 'Retry from beginning' to send the complete file."
            )
            DiagnosticErrorCode.RESUME_PARTIAL_CORRUPTED -> if (id) Triple(
                "File parsial tidak valid atau rusak",
                "Verifikasi SHA-256 bagian awal file sementara tidak cocok dengan file sumber.",
                "File sementara yang rusak telah ditolak. Gunakan 'Ulangi dari awal'."
            ) else Triple(
                "Partial file corrupted",
                "SHA-256 verification of the partial file prefix did not match the source file.",
                "The corrupted partial data was rejected. Choose 'Retry from beginning'."
            )
            DiagnosticErrorCode.RESUME_INVALID_OFFSET -> if (id) Triple(
                "Offset resume tidak valid",
                "Posisi lanjut yang dilaporkan perangkat penerima tidak sesuai ukuran file.",
                "Gunakan 'Ulangi dari awal' untuk memulai transfer bersih."
            ) else Triple(
                "Invalid resume offset",
                "The reported resume offset is outside the valid range for this file.",
                "Choose 'Retry from beginning' to start a clean transfer."
            )
            DiagnosticErrorCode.RESUME_EXPIRED -> if (id) Triple(
                "Sesi transfer kedaluwarsa",
                "Batas waktu penyimpanan file sementara (24 jam) telah habis dan dibersihkan otomatis.",
                "Gunakan 'Ulangi dari awal' untuk mengirim file kembali."
            ) else Triple(
                "Transfer expired",
                "The 24-hour retention window for partial data expired and was cleaned up.",
                "Choose 'Retry from beginning' to send the file again."
            )
        }
    }
}
