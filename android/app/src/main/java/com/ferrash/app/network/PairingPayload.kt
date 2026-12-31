package com.ferrash.app.network

import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.settings.TrustedDevice
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Locale

/**
 * Payload pairing out-of-band lintas platform Windows <-> Android:
 * `ferrash://pair?v=1&id=<device_id>&name=<url_encoded_name>&type=<windows|android|other>&fp=<64-hex-sha256>&port=<port>&ip=<ip>`
 */
data class PairingPayload(
    val deviceId: String,
    val deviceName: String,
    val deviceType: DeviceType,
    val certFingerprint: String,
    val ip: String?,
    val port: Int
) {
    fun toUri(): String {
        val sb = StringBuilder()
        sb.append(PAIRING_URI_SCHEME)
        sb.append("v=").append(PAIRING_PAYLOAD_VERSION)
        sb.append("&id=").append(percentEncode(deviceId))
        sb.append("&name=").append(percentEncode(deviceName))
        sb.append("&type=").append(deviceType.protocolValue)
        sb.append("&fp=").append(certFingerprint.uppercase(Locale.US))
        sb.append("&port=").append(port)
        val cleanIp = ip?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanIp != null) {
            sb.append("&ip=").append(percentEncode(cleanIp))
        }
        return sb.toString()
    }

    companion object {
        const val PAIRING_URI_SCHEME = "ferrash://pair?"
        const val PAIRING_PAYLOAD_VERSION = "1"
        const val MAX_PAIRING_URI_BYTES = 1024

        fun parseUri(raw: String): Result<PairingPayload> {
            val trimmed = raw.trim()
            if (trimmed.toByteArray(Charsets.UTF_8).size > MAX_PAIRING_URI_BYTES) {
                return Result.failure(IllegalArgumentException("Pairing code exceeds maximum allowed length."))
            }
            if (!trimmed.startsWith(PAIRING_URI_SCHEME)) {
                return Result.failure(IllegalArgumentException("Invalid pairing code format (expected ferrash://pair?...)"))
            }
            val query = trimmed.removePrefix(PAIRING_URI_SCHEME)
            val seenKeys = HashSet<String>()
            var version: String? = null
            var id: String? = null
            var name: String? = null
            var dtype: String? = null
            var fp: String? = null
            var ip: String? = null
            var port: Int? = null

            for (pair in query.split('&')) {
                if (pair.isEmpty()) continue
                val eq = pair.indexOf('=')
                if (eq <= 0) return Result.failure(IllegalArgumentException("Malformed pairing parameter."))
                val key = pair.substring(0, eq)
                if (!seenKeys.add(key)) {
                    return Result.failure(IllegalArgumentException("Duplicate pairing parameter '$key'."))
                }
                val decoded = percentDecode(pair.substring(eq + 1)).getOrElse {
                    return Result.failure(it)
                }
                when (key) {
                    "v" -> version = decoded
                    "id" -> id = decoded
                    "name" -> name = decoded
                    "type" -> dtype = decoded
                    "fp" -> fp = decoded
                    "ip" -> ip = decoded
                    "port" -> {
                        port = decoded.toIntOrNull()
                            ?: return Result.failure(IllegalArgumentException("Invalid port in pairing code."))
                    }
                }
            }

            if (version != PAIRING_PAYLOAD_VERSION) {
                return Result.failure(IllegalArgumentException("Unsupported pairing code version."))
            }
            val rawId = id ?: return Result.failure(IllegalArgumentException("Missing device ID in pairing code."))
            val safeId = runCatching { FerrashProtocol.validateDeviceId(rawId) }.getOrElse {
                return Result.failure(IllegalArgumentException("Invalid device ID in pairing code."))
            }
            val cleanFp = fp?.trim()?.uppercase(Locale.US)
                ?: return Result.failure(IllegalArgumentException("Missing certificate fingerprint in pairing code."))
            if (!TrustedDevice.isValidFingerprint(cleanFp)) {
                return Result.failure(IllegalArgumentException("Invalid SHA-256 fingerprint in pairing code."))
            }
            val parsedPort = port ?: return Result.failure(IllegalArgumentException("Missing port in pairing code."))
            if (!ProtocolConstants.isValidPort(parsedPort)) {
                return Result.failure(IllegalArgumentException("Port in pairing code must be between 1024 and 65535."))
            }
            val cleanIp = ip?.trim()?.takeIf { it.isNotEmpty() }
            if (cleanIp != null && !isValidIpLiteral(cleanIp)) {
                return Result.failure(IllegalArgumentException("Invalid IP address in pairing code."))
            }

            val safeName = runCatching { FerrashProtocol.sanitizeDeviceName(name ?: safeId) }.getOrElse {
                return Result.failure(IllegalArgumentException(it.message ?: "Invalid device name in pairing code."))
            }
            val deviceType = DeviceType.fromProtocolValue(dtype)
            return Result.success(
                PairingPayload(
                    deviceId = safeId,
                    deviceName = safeName,
                    deviceType = deviceType,
                    certFingerprint = cleanFp,
                    ip = cleanIp,
                    port = parsedPort
                )
            )
        }

        /** Pure syntactic IPv4/IPv6 literal validator — never triggers DNS resolution (F13). */
        internal fun isValidIpLiteral(text: String): Boolean {
            val ipv4 = text.split('.')
            if (ipv4.size == 4 && ipv4.all { part ->
                    part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' } &&
                        !(part.length > 1 && part.startsWith('0')) &&
                        part.toIntOrNull() in 0..255
                }
            ) {
                return true
            }
            return isValidIpv6Literal(text)
        }

        private fun isValidIpv6Literal(raw: String): Boolean {
            // Strip optional zone ID (e.g. fe80::1%wlan0) and validate zone token safely.
            val percentIdx = raw.indexOf('%')
            val addrPart = if (percentIdx >= 0) {
                val zone = raw.substring(percentIdx + 1)
                if (zone.isEmpty() || zone.length > 32 || !zone.all { it.isLetterOrDigit() || it == '_' || it == '-' || it == '.' }) {
                    return false
                }
                raw.substring(0, percentIdx)
            } else {
                raw
            }
            if (!addrPart.contains(':') || addrPart.length < 2 || addrPart.length > 45) return false
            if (addrPart.contains(":::")) return false

            val halves = addrPart.split("::")
            if (halves.size > 2) return false
            val hasCompression = halves.size == 2

            val leftGroups = if (halves[0].isEmpty()) emptyList() else halves[0].split(':')
            val rightGroups = if (hasCompression && halves[1].isNotEmpty()) halves[1].split(':') else emptyList()
            if (!hasCompression && (addrPart.startsWith(':') || addrPart.endsWith(':'))) return false

            val allGroups = leftGroups + rightGroups
            var groupCount = 0
            for ((idx, group) in allGroups.withIndex()) {
                if (group.isEmpty()) return false
                // Optional trailing IPv4-mapped suffix (e.g. ::ffff:192.168.1.1)
                if (idx == allGroups.lastIndex && group.contains('.')) {
                    val v4 = group.split('.')
                    val v4Ok = v4.size == 4 && v4.all { p ->
                        p.isNotEmpty() && p.length <= 3 && p.all { it in '0'..'9' } &&
                            !(p.length > 1 && p.startsWith('0')) &&
                            p.toIntOrNull() in 0..255
                    }
                    if (!v4Ok) return false
                    groupCount += 2
                } else {
                    if (group.length !in 1..4 || !group.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                        return false
                    }
                    groupCount += 1
                }
            }
            return if (hasCompression) groupCount < 8 else groupCount == 8
        }

        private fun percentEncode(input: String): String {
            val bytes = input.toByteArray(Charsets.UTF_8)
            val out = StringBuilder(bytes.size)
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                val ch = c.toChar()
                if (ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '-' || ch == '_' || ch == '.' || ch == '~') {
                    out.append(ch)
                } else {
                    out.append(String.format(Locale.US, "%%%02X", c))
                }
            }
            return out.toString()
        }

        private fun percentDecode(input: String): Result<String> {
            val out = ByteArrayOutputStream(input.length)
            var i = 0
            while (i < input.length) {
                val c = input[i]
                when {
                    c == '%' -> {
                        if (i + 2 >= input.length) {
                            return Result.failure(IllegalArgumentException("Invalid percent-encoding in pairing code."))
                        }
                        val hex = input.substring(i + 1, i + 3)
                        val v = hex.toIntOrNull(16)
                            ?: return Result.failure(IllegalArgumentException("Invalid hex escape in pairing code."))
                        out.write(v)
                        i += 3
                    }
                    c == '+' -> {
                        out.write(' '.code)
                        i++
                    }
                    c.code <= 0x7F -> {
                        out.write(c.code)
                        i++
                    }
                    else -> {
                        // Preserve valid UTF-8 code points (including surrogate pairs) without low-byte truncation (F13).
                        val cp = input.codePointAt(i)
                        val charCount = Character.charCount(cp)
                        val utf8 = input.substring(i, i + charCount).toByteArray(Charsets.UTF_8)
                        out.write(utf8)
                        i += charCount
                    }
                }
            }
            return runCatching {
                val decoder = Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString()
            }.recoverCatching {
                throw IllegalArgumentException("Invalid UTF-8 byte sequence in pairing code.", it)
            }
        }
    }
}

/** Matriks QR Code ISO/IEC 18004 (`size x size`, `true` = modul gelap). */
class QrMatrix(val size: Int, val modules: BooleanArray) {
    fun get(x: Int, y: Int): Boolean = modules[y * size + x]
}

/**
 * Encoder QR Code ISO/IEC 18004 murni Kotlin (Byte Mode, ECC Level L, Versi 1..10).
 * Zero external dependencies — selaras dengan `src/network/pairing.rs`.
 */
object QrCodeEncoder {
    private data class Spec(
        val version: Int,
        val dataCodewords: Int,
        val ecPerBlock: Int,
        val blocksG1: Int,
        val dataPerG1: Int,
        val blocksG2: Int,
        val dataPerG2: Int,
        val align: IntArray
    )

    private val SPECS_L = listOf(
        Spec(1, 19, 7, 1, 19, 0, 0, intArrayOf()),
        Spec(2, 34, 10, 1, 34, 0, 0, intArrayOf(6, 18)),
        Spec(3, 55, 15, 1, 55, 0, 0, intArrayOf(6, 22)),
        Spec(4, 80, 20, 1, 80, 0, 0, intArrayOf(6, 26)),
        Spec(5, 108, 26, 1, 108, 0, 0, intArrayOf(6, 30)),
        Spec(6, 136, 18, 2, 68, 0, 0, intArrayOf(6, 34)),
        Spec(7, 156, 20, 2, 78, 0, 0, intArrayOf(6, 22, 38)),
        Spec(8, 194, 24, 2, 97, 0, 0, intArrayOf(6, 24, 42)),
        Spec(9, 232, 30, 2, 116, 0, 0, intArrayOf(6, 26, 46)),
        Spec(10, 274, 18, 2, 68, 2, 69, intArrayOf(6, 28, 50))
    )

    fun encode(data: String): QrMatrix? {
        val payload = data.toByteArray(Charsets.UTF_8)
        val spec = SPECS_L.firstOrNull { s ->
            val countBits = if (s.version <= 9) 8 else 16
            4 + countBits + payload.size * 8 <= s.dataCodewords * 8
        } ?: return null

        val bits = ArrayList<Boolean>(spec.dataCodewords * 8)
        pushBits(bits, 0b0100, 4)
        val countBits = if (spec.version <= 9) 8 else 16
        pushBits(bits, payload.size, countBits)
        for (b in payload) pushBits(bits, b.toInt() and 0xFF, 8)

        val capacityBits = spec.dataCodewords * 8
        val termLen = minOf(4, capacityBits - bits.size)
        pushBits(bits, 0, termLen)
        while (bits.size % 8 != 0) bits.add(false)

        val dataCodewords = ByteArray(spec.dataCodewords)
        var cwIdx = 0
        var i = 0
        while (i < bits.size) {
            var byteVal = 0
            for (k in 0 until 8) {
                byteVal = (byteVal shl 1) or if (bits[i + k]) 1 else 0
            }
            dataCodewords[cwIdx++] = byteVal.toByte()
            i += 8
        }
        val pad = byteArrayOf(0xEC.toByte(), 0x11)
        var pIdx = 0
        while (cwIdx < spec.dataCodewords) {
            dataCodewords[cwIdx++] = pad[pIdx++ % 2]
        }

        val blocksData = ArrayList<ByteArray>()
        val blocksEc = ArrayList<ByteArray>()
        val gen = rsGenerator(spec.ecPerBlock)
        var offset = 0
        repeat(spec.blocksG1) {
            val slice = dataCodewords.copyOfRange(offset, offset + spec.dataPerG1)
            blocksData.add(slice)
            blocksEc.add(rsRemainder(slice, gen))
            offset += spec.dataPerG1
        }
        repeat(spec.blocksG2) {
            val slice = dataCodewords.copyOfRange(offset, offset + spec.dataPerG2)
            blocksData.add(slice)
            blocksEc.add(rsRemainder(slice, gen))
            offset += spec.dataPerG2
        }

        val finalBytes = ByteArrayOutputStream()
        val maxData = blocksData.maxOf { it.size }
        for (col in 0 until maxData) {
            for (blk in blocksData) {
                if (col < blk.size) finalBytes.write(blk[col].toInt() and 0xFF)
            }
        }
        for (col in 0 until spec.ecPerBlock) {
            for (ec in blocksEc) {
                finalBytes.write(ec[col].toInt() and 0xFF)
            }
        }
        val stream = finalBytes.toByteArray()

        val size = spec.version * 4 + 17
        val base = BooleanArray(size * size)
        val isFunc = BooleanArray(size * size)

        drawFinder(base, isFunc, size, 0, 0)
        drawFinder(base, isFunc, size, size - 7, 0)
        drawFinder(base, isFunc, size, 0, size - 7)

        for (p in 8 until size - 8) {
            val dark = p % 2 == 0
            setFunc(base, isFunc, size, p, 6, dark)
            setFunc(base, isFunc, size, 6, p, dark)
        }

        for (ay in spec.align) {
            for (ax in spec.align) {
                val overlaps = (ax <= 8 && ay <= 8) ||
                    (ax >= size - 9 && ay <= 8) ||
                    (ax <= 8 && ay >= size - 9)
                if (!overlaps) drawAlignment(base, isFunc, size, ax, ay)
            }
        }

        for (p in 0..8) {
            if (p != 6) {
                isFunc[p * size + 8] = true
                isFunc[8 * size + p] = true
            }
        }
        for (p in size - 8 until size) {
            isFunc[8 * size + p] = true
            isFunc[p * size + 8] = true
        }
        setFunc(base, isFunc, size, 8, size - 8, true)

        if (spec.version >= 7) {
            drawVersionBits(base, isFunc, size, spec.version)
        }

        var bitIdx = 0
        val totalBits = stream.size * 8
        var upward = true
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right--
            for (step in 0 until size) {
                val y = if (upward) size - 1 - step else step
                for (dx in 0..1) {
                    val x = right - dx
                    if (!isFunc[y * size + x]) {
                        val dark = if (bitIdx < totalBits) {
                            val b = stream[bitIdx / 8].toInt() and 0xFF
                            ((b ushr (7 - (bitIdx % 8))) and 1) != 0
                        } else {
                            false
                        }
                        base[y * size + x] = dark
                        bitIdx++
                    }
                }
            }
            upward = !upward
            right -= 2
        }

        var bestModules = base
        var bestPenalty = Int.MAX_VALUE
        for (mask in 0..7) {
            val candidate = base.copyOf()
            for (y in 0 until size) {
                for (x in 0 until size) {
                    if (!isFunc[y * size + x] && maskCondition(mask, x, y)) {
                        candidate[y * size + x] = !candidate[y * size + x]
                    }
                }
            }
            drawFormatBits(candidate, size, mask)
            val penalty = evaluatePenalty(candidate, size)
            if (penalty < bestPenalty) {
                bestPenalty = penalty
                bestModules = candidate
            }
        }

        return QrMatrix(size, bestModules)
    }

    private fun pushBits(bits: MutableList<Boolean>, value: Int, len: Int) {
        for (i in len - 1 downTo 0) bits.add(((value ushr i) and 1) != 0)
    }

    private fun gfMul(aIn: Int, bIn: Int): Int {
        var a = aIn and 0xFF
        var b = bIn and 0xFF
        var res = 0
        repeat(8) {
            if ((b and 1) != 0) res = res xor a
            val hi = (a and 0x80) != 0
            a = (a shl 1) and 0xFF
            if (hi) a = a xor 0x1D
            b = b ushr 1
        }
        return res
    }

    private fun rsGenerator(degree: Int): ByteArray {
        val gen = IntArray(degree)
        gen[degree - 1] = 1
        var root = 1
        repeat(degree) {
            for (j in 0 until degree) {
                gen[j] = gfMul(gen[j], root)
                if (j + 1 < degree) gen[j] = gen[j] xor gen[j + 1]
            }
            root = gfMul(root, 0x02)
        }
        return ByteArray(degree) { gen[it].toByte() }
    }

    private fun rsRemainder(data: ByteArray, gen: ByteArray): ByteArray {
        val rem = IntArray(gen.size)
        for (b in data) {
            val factor = (b.toInt() and 0xFF) xor rem[0]
            for (j in 0 until rem.size - 1) rem[j] = rem[j + 1]
            rem[rem.size - 1] = 0
            for (j in gen.indices) {
                rem[j] = rem[j] xor gfMul(gen[j].toInt() and 0xFF, factor)
            }
        }
        return ByteArray(rem.size) { rem[it].toByte() }
    }

    private fun setFunc(m: BooleanArray, f: BooleanArray, size: Int, x: Int, y: Int, dark: Boolean) {
        m[y * size + x] = dark
        f[y * size + x] = true
    }

    private fun drawFinder(m: BooleanArray, f: BooleanArray, size: Int, ox: Int, oy: Int) {
        for (dy in -1..7) {
            for (dx in -1..7) {
                val x = ox + dx
                val y = oy + dy
                if (x !in 0 until size || y !in 0 until size) continue
                val dark = dx in 0..6 && dy in 0..6 &&
                    (dx == 0 || dx == 6 || dy == 0 || dy == 6 || (dx in 2..4 && dy in 2..4))
                setFunc(m, f, size, x, y, dark)
            }
        }
    }

    private fun drawAlignment(m: BooleanArray, f: BooleanArray, size: Int, cx: Int, cy: Int) {
        for (dy in -2..2) {
            for (dx in -2..2) {
                val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                setFunc(m, f, size, cx + dx, cy + dy, dist != 1)
            }
        }
    }

    private fun drawFormatBits(m: BooleanArray, size: Int, mask: Int) {
        val data = (0b01 shl 3) or mask
        var rem = data
        repeat(10) { rem = (rem shl 1) xor ((rem ushr 9) * 0x537) }
        val bits = ((data shl 10) or rem) xor 0x5412

        for (i in 0..5) m[i * size + 8] = ((bits ushr i) and 1) != 0
        m[7 * size + 8] = ((bits ushr 6) and 1) != 0
        m[8 * size + 8] = ((bits ushr 7) and 1) != 0
        m[8 * size + 7] = ((bits ushr 8) and 1) != 0
        for (i in 9..14) m[8 * size + (14 - i)] = ((bits ushr i) and 1) != 0

        for (i in 0..7) m[8 * size + (size - 1 - i)] = ((bits ushr i) and 1) != 0
        for (i in 8..14) m[(size - 15 + i) * size + 8] = ((bits ushr i) and 1) != 0
    }

    private fun drawVersionBits(m: BooleanArray, f: BooleanArray, size: Int, version: Int) {
        var rem = version
        repeat(12) { rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25) }
        val bits = (version shl 12) or rem
        for (i in 0 until 18) {
            val dark = ((bits ushr i) and 1) != 0
            val a = size - 11 + (i % 3)
            val b = i / 3
            setFunc(m, f, size, a, b, dark)
            setFunc(m, f, size, b, a, dark)
        }
    }

    private fun maskCondition(mask: Int, x: Int, y: Int): Boolean = when (mask) {
        0 -> (x + y) % 2 == 0
        1 -> y % 2 == 0
        2 -> x % 3 == 0
        3 -> (x + y) % 3 == 0
        4 -> ((y / 2) + (x / 3)) % 2 == 0
        5 -> ((x * y) % 2) + ((x * y) % 3) == 0
        6 -> (((x * y) % 2) + ((x * y) % 3)) % 2 == 0
        else -> (((x + y) % 2) + ((x * y) % 3)) % 2 == 0
    }

    private fun evaluatePenalty(m: BooleanArray, size: Int): Int {
        var score = 0
        for (y in 0 until size) {
            var run = 1
            for (x in 1 until size) {
                if (m[y * size + x] == m[y * size + x - 1]) run++
                else {
                    if (run >= 5) score += run - 2
                    run = 1
                }
            }
            if (run >= 5) score += run - 2
        }
        for (x in 0 until size) {
            var run = 1
            for (y in 1 until size) {
                if (m[y * size + x] == m[(y - 1) * size + x]) run++
                else {
                    if (run >= 5) score += run - 2
                    run = 1
                }
            }
            if (run >= 5) score += run - 2
        }
        for (y in 0 until size - 1) {
            for (x in 0 until size - 1) {
                val c = m[y * size + x]
                if (c == m[y * size + x + 1] && c == m[(y + 1) * size + x] && c == m[(y + 1) * size + x + 1]) {
                    score += 3
                }
            }
        }
        var dark = 0
        for (b in m) if (b) dark++
        val total = size * size
        val k = (kotlin.math.abs(dark * 20 - total * 10) + total - 1) / total - 1
        if (k > 0) score += k * 10
        return score
    }
}
