package com.ferrash.app.network

import java.io.IOException
import java.util.Locale

/**
 * Normative structured error codes (`E1001..E5007`) synchronized with `src/network/errors.rs`
 * and `PROTOCOL_V2.md` §9.
 */
enum class FerrashErrorCode(val code: Int, val symbolic: String, val retryable: Boolean) {
    // 1xxx — Transport (local)
    CONN_REFUSED(1001, "CONN_REFUSED", true),
    CONN_TIMEOUT(1002, "CONN_TIMEOUT", true),
    HOST_UNREACHABLE(1003, "HOST_UNREACHABLE", false),

    // 2xxx — Security & Authentication (NEVER auto-retried)
    TLS_HANDSHAKE_FAILED(2001, "TLS_HANDSHAKE_FAILED", false),
    FINGERPRINT_MISMATCH(2002, "FINGERPRINT_MISMATCH", false),
    AUTH_FAILED(2003, "AUTH_FAILED", false),
    TRUST_REVOKED(2004, "TRUST_REVOKED", false),
    CERT_EXPIRED_OR_NOT_YET_VALID(2005, "CERT_EXPIRED_OR_NOT_YET_VALID", false),

    // 3xxx — Protocol & Session Control
    UNSUPPORTED_VERSION(3001, "UNSUPPORTED_VERSION", false),
    MALFORMED_FRAME(3002, "MALFORMED_FRAME", false),
    UNEXPECTED_MESSAGE(3003, "UNEXPECTED_MESSAGE", false),
    RECEIVER_UNAVAILABLE(3004, "RECEIVER_UNAVAILABLE", false),
    DUPLICATE_TRANSFER(3005, "DUPLICATE_TRANSFER", false),
    RECEIVER_REJECTED(3006, "RECEIVER_REJECTED", false),
    APPROVAL_TIMEOUT(3007, "APPROVAL_TIMEOUT", false),

    // 4xxx — Storage & Path Security
    INSUFFICIENT_STORAGE(4001, "INSUFFICIENT_STORAGE", false),
    INVALID_PATH_OR_FILENAME(4002, "INVALID_PATH_OR_FILENAME", false),
    STORAGE_IO_ERROR(4003, "STORAGE_IO_ERROR", false),

    // 5xxx — Integrity & Resume
    INTEGRITY_MISMATCH(5001, "INTEGRITY_MISMATCH", false),
    TRANSFER_INTERRUPTED(5002, "TRANSFER_INTERRUPTED", true),
    RESUME_TOKEN_INVALID(5003, "RESUME_TOKEN_INVALID", false),
    RESUME_IN_PROGRESS(5004, "RESUME_IN_PROGRESS", false),
    RESUME_EXPIRED(5005, "RESUME_EXPIRED", false),
    RESUME_MANIFEST_MISMATCH(5006, "RESUME_MANIFEST_MISMATCH", false),
    RESUME_PREFIX_MISMATCH(5007, "RESUME_PREFIX_MISMATCH", false);

    companion object {
        private val byCode = entries.associateBy { it.code }
        fun fromCode(code: Int): FerrashErrorCode? = byCode[code]
    }
}

class FerrashProtocolV2Exception(
    val errorCode: FerrashErrorCode,
    message: String,
    cause: Throwable? = null
) : IOException("[E${errorCode.code}(${errorCode.symbolic})] $message", cause)

/**
 * Non-sensitive diagnostic logger. Defensively redacts any field key mentioning token/secret/key/password.
 */
object FerrashDiagLog {
    fun log(component: String, event: String, vararg fields: Pair<String, String>) {
        val sb = StringBuilder()
        sb.append('[').append(System.currentTimeMillis()).append("][Ferrash][").append(component).append("] event=").append(event)
        for ((k, v) in fields) {
            val lower = k.lowercase(Locale.US)
            val safe = if ("token" in lower || "secret" in lower || "key" in lower || "password" in lower) {
                "<REDACTED>"
            } else {
                v
            }
            sb.append(' ').append(k).append('=').append(safe)
        }
        runCatching {
            android.util.Log.i("FerrashNet", sb.toString())
        }.onFailure {
            // Headless JVM unit-test fallback
            System.err.println(sb.toString())
        }
    }
}
