package com.ferrash.app.network

import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.StrictJson.strictArray
import com.ferrash.app.network.StrictJson.strictBoolean
import com.ferrash.app.network.StrictJson.strictInt
import com.ferrash.app.network.StrictJson.strictLong
import com.ferrash.app.network.StrictJson.strictOptString
import com.ferrash.app.network.StrictJson.strictString
import com.ferrash.app.network.StrictJson.strictStringList
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.util.Locale

/** Metadata satu file pada pesan `transfer_offer`. */
data class TransferFileMeta(
    val name: String,
    val sizeBytes: Long,
    val relativePath: String? = null
)

/**
 * Pesan kontrol protokol Ferrash bertag `"type"` (snake_case).
 * 100% sinkron dengan `enum ProtocolMessage` pada `src/network/protocol.rs` (Ferrash Windows).
 */
sealed class ProtocolMessage {
    data class Hello(
        val deviceId: String,
        val deviceName: String,
        val deviceType: DeviceType,
        val protocolVersion: String,
        val listenPort: Int,
        val certFingerprint: String? = null,
        val capabilities: List<String> = STAGE3_CAPABILITIES
    ) : ProtocolMessage()

    data class HelloAck(
        val deviceId: String,
        val deviceName: String,
        val deviceType: DeviceType,
        val protocolVersion: String,
        val accepted: Boolean,
        val reason: String? = null,
        val certFingerprint: String? = null,
        val capabilities: List<String> = STAGE3_CAPABILITIES
    ) : ProtocolMessage()

    data class TransferOffer(
        val transferId: String,
        val senderId: String,
        val senderName: String,
        val senderType: DeviceType,
        val protocolVersion: String,
        val senderFingerprint: String? = null,
        val files: List<TransferFileMeta>
    ) : ProtocolMessage()

    data class TransferDecision(
        val transferId: String,
        val accepted: Boolean,
        val reason: String? = null
    ) : ProtocolMessage()

    data class FileStart(
        val transferId: String,
        val fileIndex: Int,
        val fileName: String,
        val sizeBytes: Long
    ) : ProtocolMessage()

    data class FileDone(
        val transferId: String,
        val fileIndex: Int,
        val sha256: String
    ) : ProtocolMessage()

    data class FileVerified(
        val transferId: String,
        val fileIndex: Int,
        val ok: Boolean,
        val message: String? = null
    ) : ProtocolMessage()

    data class TransferComplete(
        val transferId: String
    ) : ProtocolMessage()

    data class TransferCancel(
        val transferId: String,
        val reason: String
    ) : ProtocolMessage()

    data class Error(
        val code: String,
        val message: String
    ) : ProtocolMessage()

    companion object {
        val STAGE3_CAPABILITIES: List<String> = listOf("tls_v1", "handshake_v1", "file_transfer_v1")
    }
}

/** Hasil pembacaan satu frame ber-tag (zero-copy untuk chunk biner). */
sealed class WireFrame {
    data class Json(val message: ProtocolMessage) : WireFrame()
    data class Chunk(val length: Int) : WireFrame()
}

/** Error terstruktur pada serialisasi, framing, atau validasi protokol Ferrash. */
class ProtocolException(message: String, cause: Throwable? = null) : IOException(message, cause)

/**
 * Implementasi framing 5-byte `[1-byte tag][4-byte u32 BE length][payload]` dan validasi ketat
 * protokol Ferrash.
 */
object FerrashProtocol {
    const val MAX_IDENTITY_FIELD_LEN = 64

    fun sanitizeDeviceName(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            throw ProtocolException("Invalid field 'device_name': must not be empty")
        }
        if (trimmed.any { it.isISOControl() || ProtocolConstants.isSpoofingUnicodeChar(it) }) {
            throw ProtocolException("Invalid field 'device_name': contains disallowed control, BiDi, or zero-width characters")
        }
        if (trimmed.codePointCount(0, trimmed.length) > MAX_IDENTITY_FIELD_LEN) {
            throw ProtocolException("Invalid field 'device_name': exceeds $MAX_IDENTITY_FIELD_LEN characters")
        }
        return trimmed
    }

    fun validateDeviceId(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_IDENTITY_FIELD_LEN) {
            throw ProtocolException("Invalid field 'device_id': length must be 1..=$MAX_IDENTITY_FIELD_LEN")
        }
        val validChars = trimmed.all {
            it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_'
        }
        if (!validChars) {
            throw ProtocolException("Invalid field 'device_id': contains disallowed characters")
        }
        return trimmed
    }

    fun validateSha256Hex(raw: String): String {
        val trimmed = raw.trim()
        val isHex = trimmed.length == 64 && trimmed.all {
            it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
        }
        if (!isHex) {
            throw ProtocolException("Invalid field 'sha256': must be 64 hexadecimal characters")
        }
        return trimmed.lowercase(Locale.US)
    }

    fun isCompatibleProtocol(remoteVersion: String): Boolean {
        val localMajor = ProtocolConstants.PROTOCOL_VERSION.substringBefore('.')
        val remoteMajor = remoteVersion.trim().substringBefore('.')
        return localMajor.isNotEmpty() && localMajor == remoteMajor
    }

    fun validateMessage(msg: ProtocolMessage) {
        when (msg) {
            is ProtocolMessage.Hello -> {
                validateDeviceId(msg.deviceId)
                sanitizeDeviceName(msg.deviceName)
                if (!ProtocolConstants.isValidPort(msg.listenPort)) {
                    throw ProtocolException("Invalid field 'listen_port': must be 1024..65535")
                }
                if (!isCompatibleProtocol(msg.protocolVersion)) {
                    throw ProtocolException("Incompatible protocol version v${msg.protocolVersion}")
                }
            }
            is ProtocolMessage.HelloAck -> {
                validateDeviceId(msg.deviceId)
                sanitizeDeviceName(msg.deviceName)
                if (!isCompatibleProtocol(msg.protocolVersion)) {
                    throw ProtocolException("Incompatible protocol version v${msg.protocolVersion}")
                }
            }
            is ProtocolMessage.TransferOffer -> {
                validateDeviceId(msg.transferId)
                validateDeviceId(msg.senderId)
                sanitizeDeviceName(msg.senderName)
                if (!isCompatibleProtocol(msg.protocolVersion)) {
                    throw ProtocolException("Incompatible protocol version v${msg.protocolVersion}")
                }
                if (msg.files.isEmpty() || msg.files.size > ProtocolConstants.MAX_FILES_PER_OFFER) {
                    throw ProtocolException("Invalid field 'files': count must be 1..=${ProtocolConstants.MAX_FILES_PER_OFFER}")
                }
                var totalBytes = 0L
                for (file in msg.files) {
                    if (!ProtocolConstants.isSafeFileName(file.name)) {
                        throw ProtocolException("Blocked unsafe file name '${file.name}'")
                    }
                    if (file.sizeBytes < 0L || file.sizeBytes > ProtocolConstants.MAX_FILE_SIZE_BYTES) {
                        throw ProtocolException("Invalid file size for '${file.name}'")
                    }
                    if (Long.MAX_VALUE - totalBytes < file.sizeBytes) {
                        throw ProtocolException("Total transfer size overflows 64-bit integer")
                    }
                    totalBytes += file.sizeBytes
                    val rel = file.relativePath
                    if (rel != null) {
                        if (!ProtocolConstants.isSafeRelativePath(rel)) {
                            throw ProtocolException("Blocked unsafe relative path '$rel'")
                        }
                        if (rel.substringAfterLast('/') != file.name) {
                            throw ProtocolException("Relative path leaf does not match file name '${file.name}'")
                        }
                    }
                }
            }
            is ProtocolMessage.TransferDecision -> validateDeviceId(msg.transferId)
            is ProtocolMessage.TransferComplete -> validateDeviceId(msg.transferId)
            is ProtocolMessage.TransferCancel -> validateDeviceId(msg.transferId)
            is ProtocolMessage.FileVerified -> validateDeviceId(msg.transferId)
            is ProtocolMessage.FileStart -> {
                validateDeviceId(msg.transferId)
                if (msg.fileIndex < 0) throw ProtocolException("Invalid field 'file_index'")
                if (!ProtocolConstants.isSafeFileName(msg.fileName)) {
                    throw ProtocolException("Blocked unsafe file name '${msg.fileName}'")
                }
                if (msg.sizeBytes < 0L || msg.sizeBytes > ProtocolConstants.MAX_FILE_SIZE_BYTES) {
                    throw ProtocolException("Invalid field 'size_bytes'")
                }
            }
            is ProtocolMessage.FileDone -> {
                validateDeviceId(msg.transferId)
                if (msg.fileIndex < 0) throw ProtocolException("Invalid field 'file_index'")
                validateSha256Hex(msg.sha256)
            }
            is ProtocolMessage.Error -> {
                if (msg.code.isBlank() || msg.message.isBlank()) {
                    throw ProtocolException("Invalid error message: code and message must not be empty")
                }
            }
        }
    }

    /** Menulis satu pesan kontrol JSON secara coalesced (`[0x01][4-byte u32 BE length][JSON]`). */
    fun writeJsonFrame(out: OutputStream, message: ProtocolMessage) {
        val payload = encodeToJson(message).toString().toByteArray(Charsets.UTF_8)
        if (payload.size > ProtocolConstants.MAX_CONTROL_MESSAGE_BYTES) {
            throw ProtocolException("Control message too large (${payload.size} bytes)")
        }
        val frame = ByteArray(5 + payload.size)
        frame[0] = ProtocolConstants.FRAME_TAG_JSON
        frame[1] = ((payload.size ushr 24) and 0xFF).toByte()
        frame[2] = ((payload.size ushr 16) and 0xFF).toByte()
        frame[3] = ((payload.size ushr 8) and 0xFF).toByte()
        frame[4] = (payload.size and 0xFF).toByte()
        System.arraycopy(payload, 0, frame, 5, payload.size)
        out.write(frame)
        out.flush()
    }

    /** Menulis satu potongan biner mentah dari buffer coalesced (`buf[5 until 5+length]` berisi data). */
    fun writeChunkFrameCoalesced(out: OutputStream, coalescedBuf: ByteArray, length: Int) {
        if (length <= 0) throw ProtocolException("Chunk frame cannot be empty")
        if (length > ProtocolConstants.CHUNK_SIZE_BYTES || coalescedBuf.size < 5 + length) {
            throw ProtocolException("Chunk too large ($length bytes)")
        }
        coalescedBuf[0] = ProtocolConstants.FRAME_TAG_CHUNK
        coalescedBuf[1] = ((length ushr 24) and 0xFF).toByte()
        coalescedBuf[2] = ((length ushr 16) and 0xFF).toByte()
        coalescedBuf[3] = ((length ushr 8) and 0xFF).toByte()
        coalescedBuf[4] = (length and 0xFF).toByte()
        out.write(coalescedBuf, 0, 5 + length)
    }

    /** Menulis satu potongan biner mentah dengan header `[0x02][4-byte u32 BE length][bytes]`. */
    fun writeChunkFrame(out: OutputStream, buffer: ByteArray, length: Int) {
        if (length <= 0) throw ProtocolException("Chunk frame cannot be empty")
        if (length > ProtocolConstants.CHUNK_SIZE_BYTES) {
            throw ProtocolException("Chunk too large ($length bytes)")
        }
        val frame = ByteArray(5 + length)
        frame[0] = ProtocolConstants.FRAME_TAG_CHUNK
        frame[1] = ((length ushr 24) and 0xFF).toByte()
        frame[2] = ((length ushr 16) and 0xFF).toByte()
        frame[3] = ((length ushr 8) and 0xFF).toByte()
        frame[4] = (length and 0xFF).toByte()
        System.arraycopy(buffer, 0, frame, 5, length)
        out.write(frame)
    }

    /**
     * Membaca satu frame protokol. Bila frame berupa chunk biner, datanya langsung ditulis
     * ke [reusableChunkBuffer] (ukuran >= 64 KB) agar tidak ada alokasi array per chunk.
     */
    fun readWireFrame(input: DataInputStream, reusableChunkBuffer: ByteArray): WireFrame {
        val tag = input.readByte()
        val length = input.readInt() // big-endian 32-bit signed; reject negative / overflow

        return when (tag) {
            ProtocolConstants.FRAME_TAG_JSON -> {
                if (length <= 0) throw ProtocolException("Received empty JSON protocol frame")
                if (length > ProtocolConstants.MAX_CONTROL_MESSAGE_BYTES) {
                    throw ProtocolException("JSON frame too large ($length bytes)")
                }
                val payload = ByteArray(length)
                input.readFully(payload)
                val message = decodeFromJson(String(payload, Charsets.UTF_8))
                validateMessage(message)
                WireFrame.Json(message)
            }
            ProtocolConstants.FRAME_TAG_CHUNK -> {
                if (length <= 0) throw ProtocolException("Received empty chunk frame")
                if (length > ProtocolConstants.CHUNK_SIZE_BYTES || length > reusableChunkBuffer.size) {
                    throw ProtocolException("Chunk frame too large ($length bytes)")
                }
                input.readFully(reusableChunkBuffer, 0, length)
                WireFrame.Chunk(length)
            }
            else -> throw ProtocolException(
                "Unsupported protocol frame tag: 0x${String.format(Locale.US, "%02X", tag)}"
            )
        }
    }

    /** Membaca tepat satu pesan kontrol JSON (menolak jika yang datang adalah chunk biner). */
    fun readJsonFrame(input: DataInputStream): ProtocolMessage {
        val dummy = ByteArray(0)
        return when (val frame = readWireFrame(input, dummy)) {
            is WireFrame.Json -> frame.message
            is WireFrame.Chunk -> throw ProtocolException("Expected JSON control message, received binary chunk")
        }
    }

    private fun writeHeader(out: OutputStream, tag: Byte, length: Int) {
        val header = byteArrayOf(
            tag,
            ((length ushr 24) and 0xFF).toByte(),
            ((length ushr 16) and 0xFF).toByte(),
            ((length ushr 8) and 0xFF).toByte(),
            (length and 0xFF).toByte()
        )
        out.write(header)
    }

    internal fun encodeToJson(msg: ProtocolMessage): JSONObject = JSONObject().apply {
        when (msg) {
            is ProtocolMessage.Hello -> {
                put("type", "hello")
                put("device_id", msg.deviceId)
                put("device_name", msg.deviceName)
                put("device_type", msg.deviceType.protocolValue)
                put("protocol_version", msg.protocolVersion)
                put("listen_port", msg.listenPort)
                if (msg.certFingerprint != null) put("cert_fingerprint", msg.certFingerprint)
                put("capabilities", JSONArray(msg.capabilities))
            }
            is ProtocolMessage.HelloAck -> {
                put("type", "hello_ack")
                put("device_id", msg.deviceId)
                put("device_name", msg.deviceName)
                put("device_type", msg.deviceType.protocolValue)
                put("protocol_version", msg.protocolVersion)
                put("accepted", msg.accepted)
                if (msg.reason != null) put("reason", msg.reason)
                if (msg.certFingerprint != null) put("cert_fingerprint", msg.certFingerprint)
                put("capabilities", JSONArray(msg.capabilities))
            }
            is ProtocolMessage.TransferOffer -> {
                put("type", "transfer_offer")
                put("transfer_id", msg.transferId)
                put("sender_id", msg.senderId)
                put("sender_name", msg.senderName)
                put("sender_type", msg.senderType.protocolValue)
                put("protocol_version", msg.protocolVersion)
                if (msg.senderFingerprint != null) put("sender_fingerprint", msg.senderFingerprint)
                val filesArr = JSONArray()
                for (file in msg.files) {
                    filesArr.put(
                        JSONObject().apply {
                            put("name", file.name)
                            put("size_bytes", file.sizeBytes)
                            if (file.relativePath != null) put("relative_path", file.relativePath)
                        }
                    )
                }
                put("files", filesArr)
            }
            is ProtocolMessage.TransferDecision -> {
                put("type", "transfer_decision")
                put("transfer_id", msg.transferId)
                put("accepted", msg.accepted)
                if (msg.reason != null) put("reason", msg.reason)
            }
            is ProtocolMessage.FileStart -> {
                put("type", "file_start")
                put("transfer_id", msg.transferId)
                put("file_index", msg.fileIndex)
                put("file_name", msg.fileName)
                put("size_bytes", msg.sizeBytes)
            }
            is ProtocolMessage.FileDone -> {
                put("type", "file_done")
                put("transfer_id", msg.transferId)
                put("file_index", msg.fileIndex)
                put("sha256", msg.sha256)
            }
            is ProtocolMessage.FileVerified -> {
                put("type", "file_verified")
                put("transfer_id", msg.transferId)
                put("file_index", msg.fileIndex)
                put("ok", msg.ok)
                if (msg.message != null) put("message", msg.message)
            }
            is ProtocolMessage.TransferComplete -> {
                put("type", "transfer_complete")
                put("transfer_id", msg.transferId)
            }
            is ProtocolMessage.TransferCancel -> {
                put("type", "transfer_cancel")
                put("transfer_id", msg.transferId)
                put("reason", msg.reason)
            }
            is ProtocolMessage.Error -> {
                put("type", "error")
                put("code", msg.code)
                put("message", msg.message)
            }
        }
    }

    internal fun decodeFromJson(raw: String): ProtocolMessage {
        val obj = try {
            StrictJson.parseObject(raw)
        } catch (e: JSONException) {
            throw ProtocolException("Invalid JSON payload: ${e.message}", e)
        }

        val type = try {
            obj.strictString("type")
        } catch (e: JSONException) {
            throw ProtocolException("Missing or invalid field 'type': ${e.message}", e)
        }
        return try {
            when (type) {
                "hello" -> ProtocolMessage.Hello(
                    deviceId = obj.strictString("device_id"),
                    deviceName = obj.strictString("device_name"),
                    deviceType = DeviceType.fromProtocolValue(obj.strictOptString("device_type")),
                    protocolVersion = obj.strictString("protocol_version"),
                    listenPort = obj.strictInt("listen_port"),
                    certFingerprint = obj.strictOptString("cert_fingerprint"),
                    capabilities = obj.strictStringList("capabilities")
                )
                "hello_ack" -> ProtocolMessage.HelloAck(
                    deviceId = obj.strictString("device_id"),
                    deviceName = obj.strictString("device_name"),
                    deviceType = DeviceType.fromProtocolValue(obj.strictOptString("device_type")),
                    protocolVersion = obj.strictString("protocol_version"),
                    accepted = obj.strictBoolean("accepted"),
                    reason = obj.strictOptString("reason"),
                    certFingerprint = obj.strictOptString("cert_fingerprint"),
                    capabilities = obj.strictStringList("capabilities")
                )
                "transfer_offer" -> {
                    val filesJson = obj.strictArray("files")
                    val files = ArrayList<TransferFileMeta>(filesJson.length())
                    for (i in 0 until filesJson.length()) {
                        val item = filesJson.getJSONObject(i)
                        files.add(
                            TransferFileMeta(
                                name = item.strictString("name"),
                                sizeBytes = item.strictLong("size_bytes"),
                                relativePath = item.strictOptString("relative_path")
                            )
                        )
                    }
                    ProtocolMessage.TransferOffer(
                        transferId = obj.strictString("transfer_id"),
                        senderId = obj.strictString("sender_id"),
                        senderName = obj.strictString("sender_name"),
                        senderType = DeviceType.fromProtocolValue(obj.strictOptString("sender_type")),
                        protocolVersion = obj.strictString("protocol_version"),
                        senderFingerprint = obj.strictOptString("sender_fingerprint"),
                        files = files
                    )
                }
                "transfer_decision" -> ProtocolMessage.TransferDecision(
                    transferId = obj.strictString("transfer_id"),
                    accepted = obj.strictBoolean("accepted"),
                    reason = obj.strictOptString("reason")
                )
                "file_start" -> ProtocolMessage.FileStart(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    fileName = obj.strictString("file_name"),
                    sizeBytes = obj.strictLong("size_bytes")
                )
                "file_done" -> ProtocolMessage.FileDone(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    sha256 = obj.strictString("sha256")
                )
                "file_verified" -> ProtocolMessage.FileVerified(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    ok = obj.strictBoolean("ok"),
                    message = obj.strictOptString("message")
                )
                "transfer_complete" -> ProtocolMessage.TransferComplete(
                    transferId = obj.strictString("transfer_id")
                )
                "transfer_cancel" -> ProtocolMessage.TransferCancel(
                    transferId = obj.strictString("transfer_id"),
                    reason = obj.strictString("reason")
                )
                "error" -> ProtocolMessage.Error(
                    code = obj.strictString("code"),
                    message = obj.strictString("message")
                )
                else -> throw ProtocolException("Unknown protocol message type '$type'")
            }
        } catch (e: JSONException) {
            throw ProtocolException("Missing or malformed field in '$type': ${e.message}", e)
        }
    }

    private fun JSONObject.optNullableString(key: String): String? {
        if (!has(key) || isNull(key)) return null
        return optString(key, "").takeIf { it.isNotEmpty() }
    }

    private fun JSONObject.optStringList(key: String): List<String> {
        val arr = optJSONArray(key) ?: return emptyList()
        val result = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val s = arr.optString(i, "")
            if (s.isNotEmpty()) result.add(s)
        }
        return result
    }
}
