package com.ferrash.app.domain

import java.util.Locale
import kotlin.math.abs

/**
 * Konstanta protokol dan helper format bersama yang diselaraskan 100%
 * dengan implementasi Ferrash Windows (src/config.rs & src/network/protocol.rs).
 */
object ProtocolConstants {
    const val APP_NAME = "Ferrash"
    const val APP_VERSION = "2.1.0"
    const val PROTOCOL_VERSION = "1.0"

    const val DEFAULT_PORT = 53317
    const val MIN_USER_PORT = 1024
    const val MAX_USER_PORT = 65535

    // Di Android NsdManager, akhiran ".local." ditangani oleh sistem.
    const val MDNS_SERVICE_TYPE = "_ferrash._tcp."

    const val FRAME_TAG_JSON: Byte = 0x01
    const val FRAME_TAG_CHUNK: Byte = 0x02

    const val MAX_CONTROL_MESSAGE_BYTES = 16 * 1024
    const val CHUNK_SIZE_BYTES = 64 * 1024
    const val MAX_FILES_PER_OFFER = 500
    const val MAX_FILE_NAME_CHARS = 200

    private val WINDOWS_RESERVED_NAMES = setOf(
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    )

    private val FORBIDDEN_FILE_CHARS = setOf('<', '>', ':', '"', '/', '\\', '|', '?', '*')

    /** Memeriksa apakah nomor port berada pada rentang port pengguna yang valid. */
    fun isValidPort(port: Int): Boolean = port in MIN_USER_PORT..MAX_USER_PORT

    /**
     * Rejects Unicode BiDi override/isolate spoofing chars (e.g. U+202E RLO) and zero-width chars.
     */
    fun isSpoofingUnicodeChar(ch: Char): Boolean {
        val code = ch.code
        return code in 0x202A..0x202E ||
            code in 0x2066..0x2069 ||
            code in 0x200B..0x200F ||
            code == 0x061C ||
            code == 0xFEFF
    }

    /**
     * Memvalidasi nama file agar aman lintas platform Windows <-> Android:
     * mencegah path traversal, karakter kontrol, BiDi spoofing, dan nama perangkat reserved Windows.
     * Panjang dihitung berdasarkan Unicode scalar values (code points) agar konsisten dengan Rust.
     */
    fun isSafeFileName(rawName: String): Boolean {
        if (rawName.isEmpty() || rawName.codePointCount(0, rawName.length) > MAX_FILE_NAME_CHARS) return false
        if (rawName == "." || rawName == ".." || rawName.contains("..")) return false
        if (rawName.startsWith(' ') || rawName.endsWith(' ') || rawName.endsWith('.')) return false
        if (rawName.any { it.isISOControl() || it == '\u0000' || it in FORBIDDEN_FILE_CHARS || isSpoofingUnicodeChar(it) }) {
            return false
        }

        val stem = rawName.substringBefore('.').uppercase(Locale.US)
        return stem !in WINDOWS_RESERVED_NAMES
    }

    /**
     * Memvalidasi path relatif folder lintas platform (misal `"Liburan/Hari1/foto.jpg"`):
     * hanya menerima `'/'`, menolak path absolut, backslash, dan segmen tidak aman.
     */
    fun isSafeRelativePath(rawPath: String): Boolean {
        if (rawPath.isEmpty() || rawPath.startsWith('/') || rawPath.contains('\\')) return false
        val segments = rawPath.split('/')
        if (segments.isEmpty() || segments.size > 20) return false
        return segments.all { isSafeFileName(it) }
    }

    /** Mengubah fingerprint SHA-256 hex menjadi kode verifikasi singkat XXXX-XXXX. */
    fun formatShortFingerprint(fingerprintHex: String?): String {
        if (fingerprintHex.isNullOrBlank()) return "UNVERIFIED"
        val clean = fingerprintHex.filter { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }
            .uppercase(Locale.US)
            .take(8)
        return when {
            clean.length == 8 -> "${clean.substring(0, 4)}-${clean.substring(4, 8)}"
            clean.isEmpty() -> "UNVERIFIED"
            else -> clean
        }
    }

    /** Memformat fingerprint SHA-256 penuh (64 hex) menjadi blok 4 karakter (2 baris) untuk verifikasi manual. */
    fun formatFullFingerprint(fingerprintHex: String?): String {
        if (fingerprintHex.isNullOrBlank()) return "UNVERIFIED"
        val clean = fingerprintHex.filter { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }
            .uppercase(Locale.US)
        if (clean.length != 64) return "UNVERIFIED"
        val groups = clean.chunked(4)
        return groups.subList(0, 8).joinToString(" ") + "\n" + groups.subList(8, 16).joinToString(" ")
    }

    /** Mengubah jumlah byte menjadi teks ukuran yang mudah dibaca (B, KB, MB, GB). */
    fun formatBytes(bytes: Long): String {
        val safeBytes = abs(bytes)
        val kb = 1024.0
        val mb = kb * 1024.0
        val gb = mb * 1024.0

        return when {
            safeBytes >= gb -> String.format(Locale.US, "%.2f GB", safeBytes / gb)
            safeBytes >= mb -> String.format(Locale.US, "%.1f MB", safeBytes / mb)
            safeBytes >= kb -> String.format(Locale.US, "%.1f KB", safeBytes / kb)
            else -> "$safeBytes B"
        }
    }

    /** Mengubah estimasi detik menjadi teks singkat seperti "1m 15s" atau "24s". */
    fun formatEta(seconds: Long): String {
        val safeSeconds = seconds.coerceAtLeast(0L)
        return if (safeSeconds >= 60L) {
            val mins = safeSeconds / 60L
            val secs = safeSeconds % 60L
            "${mins}m ${secs}s"
        } else {
            "${safeSeconds}s"
        }
    }
}
