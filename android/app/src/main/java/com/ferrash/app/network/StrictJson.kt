package com.ferrash.app.network

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * Strict RFC 8259 JSON validator and typed field extractor matching Rust `serde_json` semantics (F11).
 *
 * Defends against `org.json` lax coercion bugs:
 * - Rejects duplicate object keys at any nesting level (no silent last-wins).
 * - Rejects integer literals exceeding signed 64-bit `Long` range (no silent saturation / Double coercion).
 * - Rejects floats, stringified numbers, and booleans where exact integer/string/boolean types are required.
 * - Rejects truncation when extracting `Int` (e.g., `4294967296` is rejected instead of wrapping to `0`).
 */
object StrictJson {
    private const val MAX_NESTING_DEPTH = 32

    /**
     * Validates [raw] for strict RFC 8259 syntax, no duplicate keys, and in-range integers,
     * then parses it into a [JSONObject].
     */
    fun parseObject(raw: String): JSONObject {
        val scanner = Scanner(raw)
        scanner.skipWs()
        if (scanner.peek() != '{') {
            throw JSONException("Expected JSON object")
        }
        scanner.parseObject(depth = 0)
        scanner.skipWs()
        if (!scanner.isAtEnd()) {
            throw JSONException("Trailing characters after JSON object")
        }
        return JSONObject(raw)
    }

    fun JSONObject.strictString(key: String): String {
        if (!has(key) || isNull(key)) throw JSONException("Missing required string field '$key'")
        val v = get(key)
        if (v !is String) throw JSONException("Field '$key' must be a JSON string")
        return v
    }

    fun JSONObject.strictOptString(key: String): String? {
        if (!has(key) || isNull(key)) return null
        val v = get(key)
        if (v !is String) throw JSONException("Optional field '$key' must be a JSON string or null")
        return v.takeIf { it.isNotEmpty() }
    }

    fun JSONObject.strictBoolean(key: String): Boolean {
        if (!has(key) || isNull(key)) throw JSONException("Missing required boolean field '$key'")
        val v = get(key)
        if (v !is Boolean) throw JSONException("Field '$key' must be a JSON boolean")
        return v
    }

    fun JSONObject.strictOptBoolean(key: String, default: Boolean): Boolean {
        if (!has(key) || isNull(key)) return default
        val v = get(key)
        if (v !is Boolean) throw JSONException("Optional field '$key' must be a JSON boolean")
        return v
    }

    fun JSONObject.strictInt(key: String): Int {
        if (!has(key) || isNull(key)) throw JSONException("Missing required integer field '$key'")
        val v = get(key)
        return when (v) {
            is Int -> v
            is Long -> {
                if (v < Int.MIN_VALUE || v > Int.MAX_VALUE) {
                    throw JSONException("Field '$key' integer value $v out of 32-bit Int range")
                }
                v.toInt()
            }
            else -> throw JSONException("Field '$key' must be an exact JSON integer")
        }
    }

    fun JSONObject.strictOptInt(key: String): Int? {
        if (!has(key) || isNull(key)) return null
        return strictInt(key)
    }

    fun JSONObject.strictOptInt(key: String, default: Int): Int {
        if (!has(key) || isNull(key)) return default
        return strictInt(key)
    }

    fun JSONObject.strictLong(key: String): Long {
        if (!has(key) || isNull(key)) throw JSONException("Missing required long field '$key'")
        val v = get(key)
        return when (v) {
            is Int -> v.toLong()
            is Long -> v
            else -> throw JSONException("Field '$key' must be an exact 64-bit JSON integer")
        }
    }

    fun JSONObject.strictOptLong(key: String): Long? {
        if (!has(key) || isNull(key)) return null
        return strictLong(key)
    }

    fun JSONObject.strictArray(key: String): JSONArray {
        if (!has(key) || isNull(key)) throw JSONException("Missing required array field '$key'")
        val v = get(key)
        if (v !is JSONArray) throw JSONException("Field '$key' must be a JSON array")
        return v
    }

    fun JSONObject.strictOptArray(key: String): JSONArray? {
        if (!has(key) || isNull(key)) return null
        val v = get(key)
        if (v !is JSONArray) throw JSONException("Optional field '$key' must be a JSON array")
        return v
    }

    fun JSONObject.strictStringList(key: String): List<String> {
        val arr = strictOptArray(key) ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val elem = arr.get(i)
                if (elem !is String) {
                    throw JSONException("Array '$key' element $i must be a JSON string")
                }
                if (elem.isNotEmpty()) add(elem)
            }
        }
    }

    private class Scanner(private val s: String) {
        private var pos = 0

        fun isAtEnd(): Boolean = pos >= s.length

        fun peek(): Char? = if (pos < s.length) s[pos] else null

        fun skipWs() {
            while (pos < s.length) {
                when (s[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        fun parseObject(depth: Int) {
            if (depth > MAX_NESTING_DEPTH) throw JSONException("JSON nesting exceeds limit")
            expect('{')
            skipWs()
            if (peek() == '}') {
                pos++
                return
            }
            val keys = HashSet<String>()
            while (true) {
                skipWs()
                if (peek() != '"') throw JSONException("Expected JSON object key string at $pos")
                val key = parseString()
                if (!keys.add(key)) {
                    throw JSONException("Duplicate JSON key '$key'")
                }
                skipWs()
                expect(':')
                skipWs()
                parseValue(depth + 1)
                skipWs()
                when (peek()) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return
                    }
                    else -> throw JSONException("Expected ',' or '}' in JSON object at $pos")
                }
            }
        }

        private fun parseArray(depth: Int) {
            if (depth > MAX_NESTING_DEPTH) throw JSONException("JSON nesting exceeds limit")
            expect('[')
            skipWs()
            if (peek() == ']') {
                pos++
                return
            }
            while (true) {
                skipWs()
                parseValue(depth + 1)
                skipWs()
                when (peek()) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return
                    }
                    else -> throw JSONException("Expected ',' or ']' in JSON array at $pos")
                }
            }
        }

        private fun parseValue(depth: Int) {
            when (val ch = peek()) {
                '{' -> parseObject(depth)
                '[' -> parseArray(depth)
                '"' -> parseString()
                't' -> expectLiteral("true")
                'f' -> expectLiteral("false")
                'n' -> expectLiteral("null")
                '-', in '0'..'9' -> parseNumber()
                else -> throw JSONException("Unexpected token '${ch ?: "EOF"}' at $pos")
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (pos >= s.length) throw JSONException("Unterminated escape sequence")
                        when (val esc = s[pos++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > s.length) throw JSONException("Invalid unicode escape")
                                val hex = s.substring(pos, pos + 4)
                                val cp = hex.toIntOrNull(16)
                                    ?: throw JSONException("Invalid hex in unicode escape")
                                sb.append(cp.toChar())
                                pos += 4
                            }
                            else -> throw JSONException("Invalid escape '\\$esc'")
                        }
                    }
                    c.code < 0x20 -> throw JSONException("Unescaped control character in JSON string")
                    else -> sb.append(c)
                }
            }
            throw JSONException("Unterminated JSON string")
        }

        private fun parseNumber() {
            val start = pos
            if (peek() == '-') pos++
            when (val d = peek()) {
                '0' -> pos++
                in '1'..'9' -> {
                    pos++
                    while (peek() in '0'..'9') pos++
                }
                else -> throw JSONException("Invalid JSON number at $start")
            }
            var isFloat = false
            if (peek() == '.') {
                isFloat = true
                pos++
                if (peek() !in '0'..'9') throw JSONException("Invalid decimal fraction at $pos")
                while (peek() in '0'..'9') pos++
            }
            if (peek() == 'e' || peek() == 'E') {
                isFloat = true
                pos++
                if (peek() == '+' || peek() == '-') pos++
                if (peek() !in '0'..'9') throw JSONException("Invalid exponent at $pos")
                while (peek() in '0'..'9') pos++
            }
            val token = s.substring(start, pos)
            if (!isFloat && token.toLongOrNull() == null) {
                throw JSONException("JSON integer '$token' exceeds signed 64-bit range")
            }
        }

        private fun expect(ch: Char) {
            if (pos >= s.length || s[pos] != ch) {
                throw JSONException("Expected '$ch' at $pos")
            }
            pos++
        }

        private fun expectLiteral(lit: String) {
            if (!s.startsWith(lit, pos)) {
                throw JSONException("Expected '$lit' at $pos")
            }
            pos += lit.length
        }
    }
}
