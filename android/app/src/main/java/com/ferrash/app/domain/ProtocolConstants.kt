package com.ferrash.app.domain

import java.text.Normalizer
import java.util.Locale
import kotlin.math.abs

/**
 * Konstanta protokol dan helper format bersama yang diselaraskan 100%
 * dengan implementasi Ferrash Windows (src/config.rs & src/network/protocol.rs).
 */
object ProtocolConstants {
    const val APP_NAME = "Ferrash"
    const val APP_VERSION = "2.2.0"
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
    /** Batas wajar ukuran satu file (1 PiB) untuk mencegah integer overflow lintas platform. */
    const val MAX_FILE_SIZE_BYTES = 1L shl 50
    const val MAX_FILE_NAME_CHARS = 200
    /** Upper sanity cap on relative path length; platform absolute PATH_MAX pre-check is enforced in validateManifestPathsAndCollisions (R8). */
    const val MAX_RELATIVE_PATH_CHARS = 1024
    /** Maximum UTF-8 bytes per single path component (ext4/F2FS/NTFS NAME_MAX). */
    const val MAX_PATH_COMPONENT_BYTES = 255
    /** Safe Android/Linux absolute destination path byte budget (PATH_MAX 4096 minus safety margin). */
    const val MAX_ANDROID_ABS_PATH_BYTES = 4000

    private val WINDOWS_RESERVED_NAMES = setOf(
        "CON", "PRN", "AUX", "NUL",
        "CONIN$", "CONOUT$",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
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

    /** Rejects non-ASCII whitespace (NBSP U+00A0, ideological space, narrow NBSP, tabs, newlines). */
    fun isDisallowedWhitespace(ch: Char): Boolean {
        return ch != ' ' && (ch.isWhitespace() || Character.isSpaceChar(ch))
    }

    /**
     * Memvalidasi nama file agar aman lintas platform Windows <-> Android:
     * mencegah path traversal, karakter kontrol, BiDi spoofing, whitespace non-ASCII (NBSP),
     * pola temp `.ferrash-*.part`, dan nama perangkat reserved Windows.
     * Panjang dihitung berdasarkan Unicode scalar values (code points) agar konsisten dengan Rust.
     */
    fun isSafeFileName(rawName: String): Boolean {
        if (rawName.isEmpty() || rawName.codePointCount(0, rawName.length) > MAX_FILE_NAME_CHARS) return false
        if (rawName == "." || rawName == ".." || rawName.contains("..")) return false
        if (rawName.startsWith(' ') || rawName.endsWith(' ') || rawName.endsWith('.')) return false
        if (rawName.any {
                it.isISOControl() || it == '\u0000' || it in FORBIDDEN_FILE_CHARS ||
                    isSpoofingUnicodeChar(it) || isDisallowedWhitespace(it)
            }
        ) {
            return false
        }
        if (isReservedFerrashTempName(rawName)) return false

        val stem = rawName.substringBefore('.').trimEnd(' ').uppercase(Locale.US)
        return stem !in WINDOWS_RESERVED_NAMES
    }

    /** Menolak pola nama file temp internal Ferrash (`.ferrash-*.part`) agar tidak bentrok dengan staging. */
    fun isReservedFerrashTempName(rawName: String): Boolean {
        val lower = rawName.lowercase(Locale.US)
        return lower.startsWith(".ferrash-") && lower.endsWith(".part")
    }

    /**
     * Memvalidasi path relatif folder lintas platform (misal `"Liburan/Hari1/foto.jpg"`):
     * hanya menerima `'/'`, menolak path absolut, backslash, total panjang > 240 code point,
     * dan segmen tidak aman.
     */
    fun isSafeRelativePath(rawPath: String): Boolean {
        if (rawPath.isEmpty() || rawPath.startsWith('/') || rawPath.contains('\\')) return false
        if (rawPath.codePointCount(0, rawPath.length) > MAX_RELATIVE_PATH_CHARS) return false
        val segments = rawPath.split('/')
        if (segments.isEmpty() || segments.size > 20) return false
        return segments.all { isSafeFileName(it) }
    }

    /** Canonical NFC + case-folded key for cross-platform collision detection (F12). */
    fun normalizeCollisionKey(path: String): String {
        val nfc = Normalizer.normalize(path, Normalizer.Form.NFC)
        return nfc.lowercase(Locale.US)
    }

    /**
     * Validates an entire transfer manifest BEFORE user approval or filesystem writes (F12 / R8 / T3):
     * - Every entry has a valid name & relative path within `MAX_RELATIVE_PATH_CHARS`.
     * - Enforces `MAX_PATH_COMPONENT_BYTES` (255 UTF-8 bytes) per path segment matching Rust `file_manager.rs`
     *   so multi-byte CJK/Unicode filenames exceeding ext4/F2FS/NTFS limits are rejected before approval.
     * - Enforces platform absolute destination path length (`basePathByteLength + 1 + relUtf8Bytes <= MAX_ANDROID_ABS_PATH_BYTES`)
     *   using the caller's actual destination storage base path length so legitimate deep folders (> 240 chars)
     *   that fit are accepted while paths that would exceed `PATH_MAX` are rejected before transfer begins.
     * - Rejects duplicate destinations including case-only (`File.txt` vs `file.txt`) and
     *   Unicode NFC/NFD collisions (`café.txt` vs `cafe\u0301.txt`).
     * - Rejects file-vs-directory collisions within the same batch (`a/b` as file and `a/b/c` as file).
     * Returns an error message on violation, or `null` when valid.
     */
    fun validateManifestPathsAndCollisions(
        entries: List<Pair<String, String?>>,
        basePathByteLength: Int = 0
    ): String? {
        val fileKeys = HashSet<String>(entries.size)
        val dirKeys = HashSet<String>()
        val safeBaseLen = basePathByteLength.coerceAtLeast(0)
        for ((name, rel) in entries) {
            if (!isSafeFileName(name)) {
                return "Unsafe file name rejected: '$name'"
            }
            val canonical = if (rel != null) {
                if (!isSafeRelativePath(rel)) {
                    return "Unsafe or overly long relative path rejected: '$rel'"
                }
                if (rel.substringAfterLast('/') != name) {
                    return "Filename '$name' does not match relative path leaf."
                }
                rel
            } else {
                name
            }
            val parts = canonical.split('/')
            for (seg in parts) {
                val segBytes = seg.toByteArray(Charsets.UTF_8).size
                if (segBytes > MAX_PATH_COMPONENT_BYTES) {
                    return "Path component '$seg' exceeds $MAX_PATH_COMPONENT_BYTES UTF-8 bytes ($segBytes bytes)."
                }
            }
            val absBytes = safeBaseLen + 1 + canonical.toByteArray(Charsets.UTF_8).size
            if (absBytes > MAX_ANDROID_ABS_PATH_BYTES) {
                return "Destination absolute path length ($absBytes bytes) exceeds platform limit ($MAX_ANDROID_ABS_PATH_BYTES bytes)."
            }
            val normFile = normalizeCollisionKey(canonical)
            if (!fileKeys.add(normFile)) {
                return "Duplicate or case/Unicode-colliding destination path in manifest: '$canonical'"
            }
            if (parts.size > 1) {
                val sb = StringBuilder()
                for (i in 0 until parts.size - 1) {
                    if (i > 0) sb.append('/')
                    sb.append(parts[i])
                    dirKeys.add(normalizeCollisionKey(sb.toString()))
                }
            }
        }
        for (fKey in fileKeys) {
            if (fKey in dirKeys) {
                return "File-vs-directory path collision detected in manifest."
            }
        }
        return null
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
