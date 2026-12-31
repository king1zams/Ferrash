package com.ferrash.app.network

import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.StrictJson.strictArray
import com.ferrash.app.network.StrictJson.strictBoolean
import com.ferrash.app.network.StrictJson.strictInt
import com.ferrash.app.network.StrictJson.strictLong
import com.ferrash.app.network.StrictJson.strictOptArray
import com.ferrash.app.network.StrictJson.strictOptBoolean
import com.ferrash.app.network.StrictJson.strictOptInt
import com.ferrash.app.network.StrictJson.strictOptLong
import com.ferrash.app.network.StrictJson.strictOptString
import com.ferrash.app.network.StrictJson.strictString
import com.ferrash.app.network.StrictJson.strictStringList
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.DataInputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Locale

/**
 * Ferrash Protocol v2 — Normative 16-byte binary framing, manifest pagination,
 * chunk negotiation, flow control, and resume codec.
 *
 * Byte-for-byte compatible with `src/network/protocol_v2.rs` and `PROTOCOL.md`.
 */
object ProtocolV2Constants {
    const val ALPN_V2 = "ferrash/2"
    const val ALPN_V1 = "ferrash/1"

    const val WIRE_VERSION_V2: Byte = 0x02
    const val PROTOCOL_V2_MINOR = 0

    const val FRAME_HEADER_LEN = 16
    const val CHUNK_SUBHEADER_LEN = 12

    const val FLAG_END_STREAM: Int = 0x01
    const val FLAG_ACK_REQUIRED: Int = 0x02
    const val FLAG_PRIORITY: Int = 0x04
    const val FLAGS_RESERVED_MASK: Int = 0xF8

    const val MIN_CHUNK_BYTES = 64 * 1024
    const val DEFAULT_CHUNK_BYTES = 64 * 1024
    const val PREFERRED_CHUNK_BYTES = 128 * 1024
    const val MAX_CHUNK_BYTES = 256 * 1024

    const val INITIAL_CREDIT_WINDOW = 2 * 1024 * 1024
    const val MAX_CREDIT_WINDOW = 4 * 1024 * 1024

    const val MAX_FILES_PER_TRANSFER_V2 = 2_000
    const val MAX_MANIFEST_PAGE_BYTES = 64 * 1024
    const val MAX_MANIFEST_PAGES = 100
    const val MAX_MANIFEST_TOTAL_BYTES = 2 * 1024 * 1024

    val V2_CAPABILITIES = listOf(
        "manifest_pagination",
        "resume_v2",
        "window_flow_control",
        "bounded_pipeline"
    )
}

enum class MsgTypeV2(val opcode: Int) {
    SESSION_HELLO(0x01),
    SESSION_ACK(0x02),
    PING(0x03),
    PONG(0x04),
    SESSION_CLOSE(0x05),

    TRANSFER_OFFER(0x10),
    MANIFEST_PAGE(0x11),
    TRANSFER_DECISION(0x12),
    TRANSFER_CANCEL(0x13),
    TRANSFER_COMPLETE(0x14),
    TRANSFER_COMPLETE_ACK(0x15),

    FILE_START(0x20),
    FILE_CHUNK(0x21),
    FILE_DONE(0x22),
    FILE_VERIFIED(0x23),
    WINDOW_UPDATE(0x24),

    RESUME_REQUEST(0x30),
    RESUME_ACCEPT(0x31),
    RESUME_REJECT(0x32),
    RESUME_STATUS(0x33),
    RESUME_COMPLETE(0x34),

    ERROR(0x7F);

    fun maxPayloadLen(negotiatedMaxChunk: Int): Int = when (this) {
        SESSION_HELLO, SESSION_ACK -> 16 * 1024
        PING, PONG -> 64
        SESSION_CLOSE,
        TRANSFER_CANCEL,
        TRANSFER_COMPLETE_ACK,
        FILE_START,
        FILE_DONE,
        FILE_VERIFIED -> 4 * 1024
        TRANSFER_OFFER, MANIFEST_PAGE -> ProtocolV2Constants.MAX_MANIFEST_PAGE_BYTES
        TRANSFER_DECISION,
        TRANSFER_COMPLETE,
        RESUME_REQUEST,
        RESUME_ACCEPT,
        RESUME_REJECT,
        RESUME_STATUS,
        RESUME_COMPLETE,
        ERROR -> 8 * 1024
        FILE_CHUNK -> ProtocolV2Constants.CHUNK_SUBHEADER_LEN + negotiatedMaxChunk
        WINDOW_UPDATE -> 4
    }

    companion object {
        private val byOpcode = entries.associateBy { it.opcode }
        fun fromOpcode(raw: Int): MsgTypeV2? = byOpcode[raw and 0xFF]
    }
}

data class FrameHeaderV2(
    val version: Int,
    val flags: Int,
    val msgType: MsgTypeV2,
    val reserved: Int,
    val streamId: Long,
    val msgId: Long,
    val payloadLen: Int
) {
    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(ProtocolV2Constants.FRAME_HEADER_LEN).order(ByteOrder.BIG_ENDIAN)
        buf.put(version.toByte())
        buf.put(flags.toByte())
        buf.put(msgType.opcode.toByte())
        buf.put(reserved.toByte())
        buf.putInt(streamId.toInt())
        buf.putInt(msgId.toInt())
        buf.putInt(payloadLen)
        return buf.array()
    }

    companion object {
        fun decodeAndValidate(raw: ByteArray, negotiatedMaxChunk: Int): FrameHeaderV2 {
            if (raw.size != ProtocolV2Constants.FRAME_HEADER_LEN) {
                throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Header must be 16 bytes")
            }
            val version = raw[0].toInt() and 0xFF
            if (version != (ProtocolV2Constants.WIRE_VERSION_V2.toInt() and 0xFF)) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.UNSUPPORTED_VERSION,
                    "Unsupported wire version: 0x${version.toString(16)}"
                )
            }
            val flags = raw[1].toInt() and 0xFF
            if ((flags and ProtocolV2Constants.FLAGS_RESERVED_MASK) != 0) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.MALFORMED_FRAME,
                    "Non-zero reserved flag bits: 0x${flags.toString(16)}"
                )
            }
            val rawType = raw[2].toInt() and 0xFF
            val msgType = MsgTypeV2.fromOpcode(rawType)
                ?: throw FerrashProtocolV2Exception(
                    FerrashErrorCode.UNEXPECTED_MESSAGE,
                    "Unknown v2 message type: 0x${rawType.toString(16)}"
                )
            val reserved = raw[3].toInt() and 0xFF
            if (reserved != 0) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.MALFORMED_FRAME,
                    "Non-zero reserved byte: 0x${reserved.toString(16)}"
                )
            }

            val bb = ByteBuffer.wrap(raw, 4, 12).order(ByteOrder.BIG_ENDIAN)
            val streamId = bb.int.toLong() and 0xFFFFFFFFL
            val msgId = bb.int.toLong() and 0xFFFFFFFFL
            val payloadLenRaw = bb.int.toLong() and 0xFFFFFFFFL

            if (msgId == 0L) {
                throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "msg_id must be >= 1")
            }

            val effectiveChunk = negotiatedMaxChunk.coerceIn(
                ProtocolV2Constants.MIN_CHUNK_BYTES,
                ProtocolV2Constants.MAX_CHUNK_BYTES
            )
            val maxLen = msgType.maxPayloadLen(effectiveChunk).toLong()
            if (payloadLenRaw <= 0L || payloadLenRaw > maxLen) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.MALFORMED_FRAME,
                    "Invalid payload length $payloadLenRaw for $msgType (allowed 1..=$maxLen)"
                )
            }
            val payloadLen = payloadLenRaw.toInt()
            if (msgType == MsgTypeV2.WINDOW_UPDATE && payloadLen != 4) {
                throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "WINDOW_UPDATE must be 4 bytes")
            }
            if (msgType == MsgTypeV2.FILE_CHUNK && payloadLen <= ProtocolV2Constants.CHUNK_SUBHEADER_LEN) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.MALFORMED_FRAME,
                    "FILE_CHUNK must include 12B subheader plus >= 1 data byte"
                )
            }
            return FrameHeaderV2(version, flags, msgType, reserved, streamId, msgId, payloadLen)
        }
    }
}

data class FileEntryV2(
    val index: Int,
    val name: String,
    val sizeBytes: Long,
    val relativePath: String? = null
)

sealed class V2FrameBody {
    data class SessionHello(
        val protocolMinor: Int,
        val deviceId: String,
        val deviceName: String,
        val deviceType: DeviceType,
        val listenPort: Int,
        val clientNonce: String,
        val minChunkBytes: Int,
        val preferredChunkBytes: Int,
        val maxChunkBytes: Int,
        val capabilities: List<String> = ProtocolV2Constants.V2_CAPABILITIES
    ) : V2FrameBody()

    data class SessionAck(
        val inReplyTo: Long,
        val protocolMinor: Int,
        val accepted: Boolean,
        val deviceId: String,
        val deviceName: String,
        val deviceType: DeviceType,
        val serverNonce: String,
        val sessionId: String,
        val negotiatedChunkBytes: Int,
        val receiveReady: Boolean,
        val capabilities: List<String> = ProtocolV2Constants.V2_CAPABILITIES,
        val errorCode: Int? = null,
        val reason: String? = null
    ) : V2FrameBody()

    data class Ping(val data: ByteArray) : V2FrameBody()
    data class Pong(val data: ByteArray) : V2FrameBody()
    data class SessionClose(val reason: String? = null) : V2FrameBody()

    data class TransferOffer(
        val transferId: String,
        val totalFiles: Int,
        val totalBytes: Long,
        val hashAlg: String,
        val manifestSha256: String,
        val manifestPages: Int,
        val files: List<FileEntryV2>
    ) : V2FrameBody()

    data class ManifestPage(
        val transferId: String,
        val pageIndex: Int,
        val totalPages: Int,
        val files: List<FileEntryV2>
    ) : V2FrameBody()

    data class TransferDecision(
        val transferId: String,
        val accepted: Boolean,
        val initialWindowBytes: Int,
        val maxInFlightFiles: Int = 1,
        val resumeToken: String? = null,
        val resumeExpiresUnix: Long? = null,
        val errorCode: Int? = null,
        val reason: String? = null
    ) : V2FrameBody()

    data class TransferCancel(
        val transferId: String,
        val errorCode: Int,
        val keepPartialForResume: Boolean = false,
        val reason: String
    ) : V2FrameBody()

    data class TransferComplete(
        val transferId: String,
        val filesSent: Int,
        val transferSha256: String
    ) : V2FrameBody()

    data class TransferCompleteAck(
        val transferId: String,
        val verifiedFiles: Int,
        val ok: Boolean,
        val errorCode: Int? = null
    ) : V2FrameBody()

    data class FileStart(
        val transferId: String,
        val fileIndex: Int,
        val startOffset: Long,
        val sizeBytes: Long
    ) : V2FrameBody()

    data class FileChunk(
        val fileIndex: Int,
        val byteOffset: Long,
        val dataLen: Int
    ) : V2FrameBody()

    data class FileDone(
        val transferId: String,
        val fileIndex: Int,
        val bytesSent: Long,
        val sha256: String
    ) : V2FrameBody()

    data class FileVerified(
        val transferId: String,
        val fileIndex: Int,
        val ok: Boolean,
        val errorCode: Int? = null,
        val message: String? = null
    ) : V2FrameBody()

    data class WindowUpdate(val creditBytes: Int) : V2FrameBody()

    data class ResumeRequest(
        val transferId: String,
        val resumeToken: String,
        val manifestSha256: String,
        val fileIndex: Int,
        val expectedSizeBytes: Long
    ) : V2FrameBody()

    data class ResumeAccept(
        val transferId: String,
        val fileIndex: Int,
        val resumeOffset: Long,
        val prefixSha256: String,
        val initialWindowBytes: Int
    ) : V2FrameBody()

    data class ResumeReject(
        val transferId: String,
        val fileIndex: Int,
        val errorCode: Int,
        val reason: String
    ) : V2FrameBody()

    data class ResumeStatus(
        val transferId: String,
        val fileIndex: Int,
        val prefixMatched: Boolean,
        val resumeOffset: Long,
        val inReplyTo: Long? = null
    ) : V2FrameBody()

    data class ResumeComplete(
        val transferId: String,
        val verifiedFiles: Int,
        val transferSha256: String,
        val ok: Boolean
    ) : V2FrameBody()

    data class Error(
        val errorCode: Int,
        val symbolicCode: String,
        val message: String
    ) : V2FrameBody()
}

data class V2Frame(val header: FrameHeaderV2, val body: V2FrameBody)

object FerrashProtocolV2 {

    fun negotiateChunkSize(
        clientMin: Int,
        clientPref: Int,
        clientMax: Int,
        serverMin: Int,
        serverPref: Int,
        serverMax: Int
    ): Int {
        val low = maxOf(clientMin, serverMin, ProtocolV2Constants.MIN_CHUNK_BYTES)
        val high = minOf(clientMax, serverMax, ProtocolV2Constants.MAX_CHUNK_BYTES)
        if (low > high) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.MALFORMED_FRAME,
                "No overlapping chunk size range: min=$low, max=$high"
            )
        }
        return minOf(clientPref, serverPref).coerceIn(low, high)
    }

    fun computeManifestSha256(files: List<FileEntryV2>): String {
        val sorted = files.sortedBy { it.index }
        val digest = MessageDigest.getInstance("SHA-256")
        for (entry in sorted) {
            val canonical = entry.relativePath ?: entry.name
            val line = "${entry.index}\t$canonical\t${entry.sizeBytes}\n"
            digest.update(line.toByteArray(Charsets.UTF_8))
        }
        return toHexLower(digest.digest())
    }

    fun computeTransferSha256(fileHashes: List<Pair<Int, String>>): String {
        val sorted = fileHashes.sortedBy { it.first }
        val digest = MessageDigest.getInstance("SHA-256")
        for ((idx, hash) in sorted) {
            val line = "$idx\t${hash.lowercase(Locale.US)}\n"
            digest.update(line.toByteArray(Charsets.UTF_8))
        }
        return toHexLower(digest.digest())
    }

    fun validateFileEntry(entry: FileEntryV2) {
        if (entry.index < 0) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Negative file index")
        }
        if (entry.sizeBytes < 0L || entry.sizeBytes > ProtocolConstants.MAX_FILE_SIZE_BYTES) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "File size out of allowed bounds")
        }
        if (!ProtocolConstants.isSafeFileName(entry.name)) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                "Unsafe file name '${entry.name}'"
            )
        }
        val rel = entry.relativePath
        if (rel != null) {
            if (!ProtocolConstants.isSafeRelativePath(rel)) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                    "Unsafe relative_path '$rel'"
                )
            }
            val leaf = rel.substringAfterLast('/')
            if (leaf != entry.name) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                    "Manifest entry name '${entry.name}' does not match relative_path leaf '$leaf'"
                )
            }
        }
    }

    fun paginateManifest(
        transferId: String,
        files: List<FileEntryV2>
    ): Pair<List<FileEntryV2>, List<V2FrameBody.ManifestPage>> {
        if (files.isEmpty() || files.size > ProtocolV2Constants.MAX_FILES_PER_TRANSFER_V2) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.MALFORMED_FRAME,
                "Manifest file count ${files.size} out of bounds"
            )
        }
        var totalBytes = 0L
        files.forEachIndexed { idx, entry ->
            if (entry.index != idx) {
                throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Non-contiguous manifest indices")
            }
            validateFileEntry(entry)
            if (Long.MAX_VALUE - totalBytes < entry.sizeBytes) {
                throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Total byte overflow")
            }
            totalBytes += entry.sizeBytes
        }

        val probe = V2FrameBody.TransferOffer(
            transferId = transferId,
            totalFiles = files.size,
            totalBytes = totalBytes,
            hashAlg = "sha256",
            manifestSha256 = "0".repeat(64),
            manifestPages = 0,
            files = files
        )
        val probeBytes = encodeBodyJson(probe).toString().toByteArray(Charsets.UTF_8)
        if (probeBytes.size <= ProtocolV2Constants.MAX_MANIFEST_PAGE_BYTES) {
            return files to emptyList()
        }

        val pageBudget = ProtocolV2Constants.MAX_MANIFEST_PAGE_BYTES - 512
        val rawPages = mutableListOf<List<FileEntryV2>>()
        var current = mutableListOf<FileEntryV2>()
        var est = 128
        var aggregate = 0
        for (entry in files) {
            val itemBytes = encodeFileEntry(entry).toString().toByteArray(Charsets.UTF_8).size + 2
            if (current.isNotEmpty() && est + itemBytes > pageBudget) {
                aggregate += est
                rawPages.add(current)
                current = mutableListOf()
                est = 128
            }
            est += itemBytes
            current.add(entry)
        }
        if (current.isNotEmpty()) {
            aggregate += est
            rawPages.add(current)
        }
        if (rawPages.size > ProtocolV2Constants.MAX_MANIFEST_PAGES || aggregate > ProtocolV2Constants.MAX_MANIFEST_TOTAL_BYTES) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Manifest exceeds page or total byte limit")
        }
        val pages = rawPages.mapIndexed { idx, pageFiles ->
            V2FrameBody.ManifestPage(transferId, idx, rawPages.size, pageFiles)
        }
        return emptyList<FileEntryV2>() to pages
    }

    fun writeJsonFrame(
        out: OutputStream,
        msgType: MsgTypeV2,
        flags: Int,
        streamId: Long,
        msgId: Long,
        body: V2FrameBody
    ) {
        val payload = encodeBodyJson(body).toString().toByteArray(Charsets.UTF_8)
        val maxLen = msgType.maxPayloadLen(ProtocolV2Constants.MAX_CHUNK_BYTES)
        if (payload.isEmpty() || payload.size > maxLen) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.MALFORMED_FRAME,
                "Control message $msgType exceeds max ($maxLen)"
            )
        }
        val header = FrameHeaderV2(
            version = ProtocolV2Constants.WIRE_VERSION_V2.toInt(),
            flags = flags and ProtocolV2Constants.FLAGS_RESERVED_MASK.inv(),
            msgType = msgType,
            reserved = 0,
            streamId = streamId,
            msgId = msgId,
            payloadLen = payload.size
        ).encode()
        val coalesced = ByteArray(header.size + payload.size)
        System.arraycopy(header, 0, coalesced, 0, header.size)
        System.arraycopy(payload, 0, coalesced, header.size, payload.size)
        out.write(coalesced)
        out.flush()
    }

    /**
     * Writes binary `FILE_CHUNK` in a single coalesced write where file bytes are already
     * populated at `coalescedBuf[28 until 28 + dataLen]`.
     */
    fun writeChunkInPlace(
        out: OutputStream,
        streamId: Long,
        msgId: Long,
        fileIndex: Int,
        byteOffset: Long,
        coalescedBuf: ByteArray,
        dataLen: Int,
        negotiatedMaxChunk: Int
    ) {
        if (dataLen <= 0 || dataLen > negotiatedMaxChunk) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid chunk len $dataLen")
        }
        val totalLen = ProtocolV2Constants.FRAME_HEADER_LEN + ProtocolV2Constants.CHUNK_SUBHEADER_LEN + dataLen
        if (coalescedBuf.size < totalLen) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Coalesced chunk buffer too small")
        }
        val bb = ByteBuffer.wrap(coalescedBuf, 0, 28).order(ByteOrder.BIG_ENDIAN)
        bb.put(ProtocolV2Constants.WIRE_VERSION_V2)
        bb.put(0)
        bb.put(MsgTypeV2.FILE_CHUNK.opcode.toByte())
        bb.put(0)
        bb.putInt(streamId.toInt())
        bb.putInt(msgId.toInt())
        bb.putInt(ProtocolV2Constants.CHUNK_SUBHEADER_LEN + dataLen)
        bb.putInt(fileIndex)
        bb.putLong(byteOffset)
        out.write(coalescedBuf, 0, totalLen)
    }

    fun writeWindowUpdate(out: OutputStream, streamId: Long, msgId: Long, creditBytes: Int) {
        if (creditBytes <= 0 || creditBytes > ProtocolV2Constants.MAX_CREDIT_WINDOW) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid credit $creditBytes")
        }
        val buf = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN)
        buf.put(ProtocolV2Constants.WIRE_VERSION_V2)
        buf.put(ProtocolV2Constants.FLAG_PRIORITY.toByte())
        buf.put(MsgTypeV2.WINDOW_UPDATE.opcode.toByte())
        buf.put(0)
        buf.putInt(streamId.toInt())
        buf.putInt(msgId.toInt())
        buf.putInt(4)
        buf.putInt(creditBytes)
        out.write(buf.array())
        out.flush()
    }

    fun readFrameInto(
        input: DataInputStream,
        reusableChunkBuf: ByteArray,
        negotiatedMaxChunk: Int
    ): V2Frame {
        val rawHdr = ByteArray(ProtocolV2Constants.FRAME_HEADER_LEN)
        input.readFully(rawHdr)
        val header = FrameHeaderV2.decodeAndValidate(rawHdr, negotiatedMaxChunk)
        val body: V2FrameBody = when (header.msgType) {
            MsgTypeV2.FILE_CHUNK -> {
                val dataLen = header.payloadLen - ProtocolV2Constants.CHUNK_SUBHEADER_LEN
                if (dataLen > reusableChunkBuf.size) {
                    throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Chunk exceeds buffer")
                }
                val sub = ByteArray(ProtocolV2Constants.CHUNK_SUBHEADER_LEN)
                input.readFully(sub)
                val bb = ByteBuffer.wrap(sub).order(ByteOrder.BIG_ENDIAN)
                val fileIdx = bb.int
                val byteOffset = bb.long
                input.readFully(reusableChunkBuf, 0, dataLen)
                V2FrameBody.FileChunk(fileIdx, byteOffset, dataLen)
            }
            MsgTypeV2.WINDOW_UPDATE -> {
                val credit = input.readInt()
                V2FrameBody.WindowUpdate(credit)
            }
            MsgTypeV2.PING, MsgTypeV2.PONG -> {
                val data = ByteArray(header.payloadLen)
                input.readFully(data)
                if (header.msgType == MsgTypeV2.PING) V2FrameBody.Ping(data) else V2FrameBody.Pong(data)
            }
            else -> {
                val raw = ByteArray(header.payloadLen)
                input.readFully(raw)
                decodeBodyJson(header.msgType, String(raw, Charsets.UTF_8))
            }
        }
        validateBody(body)
        return V2Frame(header, body)
    }

    fun validateBody(body: V2FrameBody) {
        try {
            when (body) {
                is V2FrameBody.SessionHello -> {
                    FerrashProtocol.validateDeviceId(body.deviceId)
                    FerrashProtocol.sanitizeDeviceName(body.deviceName)
                    if (!ProtocolConstants.isValidPort(body.listenPort)) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid listen_port")
                    }
                    FerrashProtocol.validateSha256Hex(body.clientNonce)
                    if (body.minChunkBytes < ProtocolV2Constants.MIN_CHUNK_BYTES ||
                        body.maxChunkBytes > ProtocolV2Constants.MAX_CHUNK_BYTES ||
                        body.minChunkBytes > body.maxChunkBytes
                    ) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid chunk bounds")
                    }
                }
                is V2FrameBody.SessionAck -> {
                    FerrashProtocol.validateDeviceId(body.deviceId)
                    FerrashProtocol.sanitizeDeviceName(body.deviceName)
                    FerrashProtocol.validateSha256Hex(body.serverNonce)
                    FerrashProtocol.validateDeviceId(body.sessionId)
                    if (body.accepted && body.negotiatedChunkBytes !in ProtocolV2Constants.MIN_CHUNK_BYTES..ProtocolV2Constants.MAX_CHUNK_BYTES) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid negotiated_chunk_bytes")
                    }
                }
                is V2FrameBody.TransferOffer -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    if (body.totalFiles <= 0 || body.totalFiles > ProtocolV2Constants.MAX_FILES_PER_TRANSFER_V2) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "total_files out of range")
                    }
                    if (!body.hashAlg.equals("sha256", ignoreCase = true)) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.UNSUPPORTED_VERSION, "Unsupported hash_alg")
                    }
                    FerrashProtocol.validateSha256Hex(body.manifestSha256)
                    if (body.manifestPages < 0 || body.manifestPages > ProtocolV2Constants.MAX_MANIFEST_PAGES) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "manifest_pages out of range")
                    }
                    if (body.manifestPages == 0) {
                        if (body.files.size != body.totalFiles) {
                            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Inline files count mismatch")
                        }
                        var sum = 0L
                        body.files.forEachIndexed { idx, f ->
                            if (f.index != idx) throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Non-contiguous file index")
                            validateFileEntry(f)
                            if (Long.MAX_VALUE - sum < f.sizeBytes) throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Size overflow")
                            sum += f.sizeBytes
                        }
                        if (sum != body.totalBytes) {
                            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "total_bytes mismatch")
                        }
                        if (!computeManifestSha256(body.files).equals(body.manifestSha256, ignoreCase = true)) {
                            throw FerrashProtocolV2Exception(FerrashErrorCode.INTEGRITY_MISMATCH, "manifest_sha256 mismatch")
                        }
                    } else if (body.files.isNotEmpty()) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Inline files must be empty when paginated")
                    }
                }
                is V2FrameBody.ManifestPage -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    if (body.totalPages <= 0 || body.totalPages > ProtocolV2Constants.MAX_MANIFEST_PAGES ||
                        body.pageIndex < 0 || body.pageIndex >= body.totalPages || body.files.isEmpty()
                    ) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid manifest page")
                    }
                    body.files.forEach { validateFileEntry(it) }
                }
                is V2FrameBody.TransferDecision -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    if (body.accepted && body.initialWindowBytes !in 1..ProtocolV2Constants.MAX_CREDIT_WINDOW) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid initial_window_bytes")
                    }
                    body.resumeToken?.let { FerrashProtocol.validateSha256Hex(it) }
                }
                is V2FrameBody.TransferCancel -> FerrashProtocol.validateDeviceId(body.transferId)
                is V2FrameBody.TransferComplete -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    FerrashProtocol.validateSha256Hex(body.transferSha256)
                }
                is V2FrameBody.TransferCompleteAck -> FerrashProtocol.validateDeviceId(body.transferId)
                is V2FrameBody.FileStart -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    if (body.fileIndex < 0 || body.startOffset < 0 || body.sizeBytes < 0 || body.startOffset > body.sizeBytes) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid FILE_START bounds")
                    }
                }
                is V2FrameBody.FileDone -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    if (body.fileIndex < 0 || body.bytesSent < 0) throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid FILE_DONE")
                    FerrashProtocol.validateSha256Hex(body.sha256)
                }
                is V2FrameBody.FileVerified -> FerrashProtocol.validateDeviceId(body.transferId)
                is V2FrameBody.WindowUpdate -> {
                    if (body.creditBytes !in 1..ProtocolV2Constants.MAX_CREDIT_WINDOW) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid WINDOW_UPDATE credit")
                    }
                }
                is V2FrameBody.ResumeRequest -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    FerrashProtocol.validateSha256Hex(body.resumeToken)
                    FerrashProtocol.validateSha256Hex(body.manifestSha256)
                    if (body.fileIndex < 0 || body.expectedSizeBytes < 0) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid RESUME_REQUEST")
                    }
                }
                is V2FrameBody.ResumeAccept -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    FerrashProtocol.validateSha256Hex(body.prefixSha256)
                    if (body.fileIndex < 0 || body.resumeOffset < 0 || body.initialWindowBytes !in 1..ProtocolV2Constants.MAX_CREDIT_WINDOW) {
                        throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid RESUME_ACCEPT")
                    }
                }
                is V2FrameBody.ResumeReject -> FerrashProtocol.validateDeviceId(body.transferId)
                is V2FrameBody.ResumeStatus -> FerrashProtocol.validateDeviceId(body.transferId)
                is V2FrameBody.ResumeComplete -> {
                    FerrashProtocol.validateDeviceId(body.transferId)
                    FerrashProtocol.validateSha256Hex(body.transferSha256)
                }
                is V2FrameBody.Error -> {
                    if (body.symbolicCode.isBlank()) throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Blank error symbolic_code")
                }
                is V2FrameBody.Ping, is V2FrameBody.Pong, is V2FrameBody.SessionClose, is V2FrameBody.FileChunk -> {}
            }
        } catch (e: FerrashProtocolV2Exception) {
            throw e
        } catch (e: ProtocolException) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, e.message ?: "Validation failed", e)
        }
    }

    private fun encodeFileEntry(entry: FileEntryV2): JSONObject = JSONObject().apply {
        put("index", entry.index)
        put("name", entry.name)
        put("size_bytes", entry.sizeBytes)
        if (entry.relativePath != null) put("relative_path", entry.relativePath)
    }

    private fun decodeFileEntry(obj: JSONObject): FileEntryV2 = FileEntryV2(
        index = obj.strictInt("index"),
        name = obj.strictString("name"),
        sizeBytes = obj.strictLong("size_bytes"),
        relativePath = obj.strictOptString("relative_path")
    )

    internal fun encodeBodyJson(body: V2FrameBody): JSONObject = JSONObject().apply {
        when (body) {
            is V2FrameBody.SessionHello -> {
                put("protocol_minor", body.protocolMinor)
                put("device_id", body.deviceId)
                put("device_name", body.deviceName)
                put("device_type", body.deviceType.protocolValue)
                put("listen_port", body.listenPort)
                put("client_nonce", body.clientNonce)
                put("min_chunk_bytes", body.minChunkBytes)
                put("preferred_chunk_bytes", body.preferredChunkBytes)
                put("max_chunk_bytes", body.maxChunkBytes)
                put("capabilities", JSONArray(body.capabilities))
            }
            is V2FrameBody.SessionAck -> {
                put("in_reply_to", body.inReplyTo)
                put("protocol_minor", body.protocolMinor)
                put("accepted", body.accepted)
                put("device_id", body.deviceId)
                put("device_name", body.deviceName)
                put("device_type", body.deviceType.protocolValue)
                put("server_nonce", body.serverNonce)
                put("session_id", body.sessionId)
                put("negotiated_chunk_bytes", body.negotiatedChunkBytes)
                put("receive_ready", body.receiveReady)
                put("capabilities", JSONArray(body.capabilities))
                if (body.errorCode != null) put("error_code", body.errorCode)
                if (body.reason != null) put("reason", body.reason)
            }
            is V2FrameBody.SessionClose -> {
                if (body.reason != null) put("reason", body.reason)
            }
            is V2FrameBody.TransferOffer -> {
                put("transfer_id", body.transferId)
                put("total_files", body.totalFiles)
                put("total_bytes", body.totalBytes)
                put("hash_alg", body.hashAlg)
                put("manifest_sha256", body.manifestSha256)
                put("manifest_pages", body.manifestPages)
                val arr = JSONArray()
                body.files.forEach { arr.put(encodeFileEntry(it)) }
                put("files", arr)
            }
            is V2FrameBody.ManifestPage -> {
                put("transfer_id", body.transferId)
                put("page_index", body.pageIndex)
                put("total_pages", body.totalPages)
                val arr = JSONArray()
                body.files.forEach { arr.put(encodeFileEntry(it)) }
                put("files", arr)
            }
            is V2FrameBody.TransferDecision -> {
                put("transfer_id", body.transferId)
                put("accepted", body.accepted)
                put("initial_window_bytes", body.initialWindowBytes)
                put("max_in_flight_files", body.maxInFlightFiles)
                if (body.resumeToken != null) put("resume_token", body.resumeToken)
                if (body.resumeExpiresUnix != null) put("resume_expires_unix", body.resumeExpiresUnix)
                if (body.errorCode != null) put("error_code", body.errorCode)
                if (body.reason != null) put("reason", body.reason)
            }
            is V2FrameBody.TransferCancel -> {
                put("transfer_id", body.transferId)
                put("error_code", body.errorCode)
                put("keep_partial_for_resume", body.keepPartialForResume)
                put("reason", body.reason)
            }
            is V2FrameBody.TransferComplete -> {
                put("transfer_id", body.transferId)
                put("files_sent", body.filesSent)
                put("transfer_sha256", body.transferSha256)
            }
            is V2FrameBody.TransferCompleteAck -> {
                put("transfer_id", body.transferId)
                put("verified_files", body.verifiedFiles)
                put("ok", body.ok)
                if (body.errorCode != null) put("error_code", body.errorCode)
            }
            is V2FrameBody.FileStart -> {
                put("transfer_id", body.transferId)
                put("file_index", body.fileIndex)
                put("start_offset", body.startOffset)
                put("size_bytes", body.sizeBytes)
            }
            is V2FrameBody.FileDone -> {
                put("transfer_id", body.transferId)
                put("file_index", body.fileIndex)
                put("bytes_sent", body.bytesSent)
                put("sha256", body.sha256)
            }
            is V2FrameBody.FileVerified -> {
                put("transfer_id", body.transferId)
                put("file_index", body.fileIndex)
                put("ok", body.ok)
                if (body.errorCode != null) put("error_code", body.errorCode)
                if (body.message != null) put("message", body.message)
            }
            is V2FrameBody.ResumeRequest -> {
                put("transfer_id", body.transferId)
                put("resume_token", body.resumeToken)
                put("manifest_sha256", body.manifestSha256)
                put("file_index", body.fileIndex)
                put("expected_size_bytes", body.expectedSizeBytes)
            }
            is V2FrameBody.ResumeAccept -> {
                put("transfer_id", body.transferId)
                put("file_index", body.fileIndex)
                put("resume_offset", body.resumeOffset)
                put("prefix_sha256", body.prefixSha256)
                put("initial_window_bytes", body.initialWindowBytes)
            }
            is V2FrameBody.ResumeReject -> {
                put("transfer_id", body.transferId)
                put("file_index", body.fileIndex)
                put("error_code", body.errorCode)
                put("reason", body.reason)
            }
            is V2FrameBody.ResumeStatus -> {
                put("transfer_id", body.transferId)
                put("file_index", body.fileIndex)
                put("prefix_matched", body.prefixMatched)
                put("resume_offset", body.resumeOffset)
                if (body.inReplyTo != null) {
                    put("in_reply_to", body.inReplyTo)
                }
            }
            is V2FrameBody.ResumeComplete -> {
                put("transfer_id", body.transferId)
                put("verified_files", body.verifiedFiles)
                put("transfer_sha256", body.transferSha256)
                put("ok", body.ok)
            }
            is V2FrameBody.Error -> {
                put("error_code", body.errorCode)
                put("symbolic_code", body.symbolicCode)
                put("message", body.message)
            }
            else -> throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Binary frame cannot encode as JSON")
        }
    }

    internal fun decodeBodyJson(msgType: MsgTypeV2, raw: String): V2FrameBody {
        val obj = try {
            StrictJson.parseObject(raw)
        } catch (e: JSONException) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Invalid JSON: ${e.message}", e)
        }
        return try {
            when (msgType) {
                MsgTypeV2.SESSION_HELLO -> V2FrameBody.SessionHello(
                    protocolMinor = obj.strictInt("protocol_minor"),
                    deviceId = obj.strictString("device_id"),
                    deviceName = obj.strictString("device_name"),
                    deviceType = DeviceType.fromProtocolValue(obj.strictOptString("device_type")),
                    listenPort = obj.strictInt("listen_port"),
                    clientNonce = obj.strictString("client_nonce"),
                    minChunkBytes = obj.strictInt("min_chunk_bytes"),
                    preferredChunkBytes = obj.strictInt("preferred_chunk_bytes"),
                    maxChunkBytes = obj.strictInt("max_chunk_bytes"),
                    capabilities = obj.strictStringList("capabilities")
                )
                MsgTypeV2.SESSION_ACK -> V2FrameBody.SessionAck(
                    inReplyTo = obj.strictLong("in_reply_to"),
                    protocolMinor = obj.strictInt("protocol_minor"),
                    accepted = obj.strictBoolean("accepted"),
                    deviceId = obj.strictString("device_id"),
                    deviceName = obj.strictString("device_name"),
                    deviceType = DeviceType.fromProtocolValue(obj.strictOptString("device_type")),
                    serverNonce = obj.strictString("server_nonce"),
                    sessionId = obj.strictString("session_id"),
                    negotiatedChunkBytes = obj.strictInt("negotiated_chunk_bytes"),
                    receiveReady = obj.strictBoolean("receive_ready"),
                    capabilities = obj.strictStringList("capabilities"),
                    errorCode = obj.strictOptInt("error_code"),
                    reason = obj.strictOptString("reason")
                )
                MsgTypeV2.SESSION_CLOSE -> V2FrameBody.SessionClose(obj.strictOptString("reason"))
                MsgTypeV2.TRANSFER_OFFER -> {
                    val arr = obj.strictOptArray("files")
                    val files = if (arr != null) List(arr.length()) { decodeFileEntry(arr.getJSONObject(it)) } else emptyList()
                    V2FrameBody.TransferOffer(
                        transferId = obj.strictString("transfer_id"),
                        totalFiles = obj.strictInt("total_files"),
                        totalBytes = obj.strictLong("total_bytes"),
                        hashAlg = obj.strictString("hash_alg"),
                        manifestSha256 = obj.strictString("manifest_sha256"),
                        manifestPages = obj.strictInt("manifest_pages"),
                        files = files
                    )
                }
                MsgTypeV2.MANIFEST_PAGE -> {
                    val arr = obj.strictArray("files")
                    val files = List(arr.length()) { decodeFileEntry(arr.getJSONObject(it)) }
                    V2FrameBody.ManifestPage(
                        transferId = obj.strictString("transfer_id"),
                        pageIndex = obj.strictInt("page_index"),
                        totalPages = obj.strictInt("total_pages"),
                        files = files
                    )
                }
                MsgTypeV2.TRANSFER_DECISION -> V2FrameBody.TransferDecision(
                    transferId = obj.strictString("transfer_id"),
                    accepted = obj.strictBoolean("accepted"),
                    initialWindowBytes = obj.strictInt("initial_window_bytes"),
                    maxInFlightFiles = obj.strictOptInt("max_in_flight_files", 1),
                    resumeToken = obj.strictOptString("resume_token"),
                    resumeExpiresUnix = obj.strictOptLong("resume_expires_unix"),
                    errorCode = obj.strictOptInt("error_code"),
                    reason = obj.strictOptString("reason")
                )
                MsgTypeV2.TRANSFER_CANCEL -> V2FrameBody.TransferCancel(
                    transferId = obj.strictString("transfer_id"),
                    errorCode = obj.strictInt("error_code"),
                    keepPartialForResume = obj.strictOptBoolean("keep_partial_for_resume", false),
                    reason = obj.strictString("reason")
                )
                MsgTypeV2.TRANSFER_COMPLETE -> V2FrameBody.TransferComplete(
                    transferId = obj.strictString("transfer_id"),
                    filesSent = obj.strictInt("files_sent"),
                    transferSha256 = obj.strictString("transfer_sha256")
                )
                MsgTypeV2.TRANSFER_COMPLETE_ACK -> V2FrameBody.TransferCompleteAck(
                    transferId = obj.strictString("transfer_id"),
                    verifiedFiles = obj.strictInt("verified_files"),
                    ok = obj.strictBoolean("ok"),
                    errorCode = obj.strictOptInt("error_code")
                )
                MsgTypeV2.FILE_START -> V2FrameBody.FileStart(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    startOffset = obj.strictLong("start_offset"),
                    sizeBytes = obj.strictLong("size_bytes")
                )
                MsgTypeV2.FILE_DONE -> V2FrameBody.FileDone(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    bytesSent = obj.strictLong("bytes_sent"),
                    sha256 = obj.strictString("sha256")
                )
                MsgTypeV2.FILE_VERIFIED -> V2FrameBody.FileVerified(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    ok = obj.strictBoolean("ok"),
                    errorCode = obj.strictOptInt("error_code"),
                    message = obj.strictOptString("message")
                )
                MsgTypeV2.RESUME_REQUEST -> V2FrameBody.ResumeRequest(
                    transferId = obj.strictString("transfer_id"),
                    resumeToken = obj.strictString("resume_token"),
                    manifestSha256 = obj.strictString("manifest_sha256"),
                    fileIndex = obj.strictInt("file_index"),
                    expectedSizeBytes = obj.strictLong("expected_size_bytes")
                )
                MsgTypeV2.RESUME_ACCEPT -> V2FrameBody.ResumeAccept(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    resumeOffset = obj.strictLong("resume_offset"),
                    prefixSha256 = obj.strictString("prefix_sha256"),
                    initialWindowBytes = obj.strictInt("initial_window_bytes")
                )
                MsgTypeV2.RESUME_REJECT -> V2FrameBody.ResumeReject(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    errorCode = obj.strictInt("error_code"),
                    reason = obj.strictString("reason")
                )
                MsgTypeV2.RESUME_STATUS -> V2FrameBody.ResumeStatus(
                    transferId = obj.strictString("transfer_id"),
                    fileIndex = obj.strictInt("file_index"),
                    prefixMatched = obj.strictBoolean("prefix_matched"),
                    resumeOffset = obj.strictLong("resume_offset"),
                    inReplyTo = obj.strictOptLong("in_reply_to")
                )
                MsgTypeV2.RESUME_COMPLETE -> V2FrameBody.ResumeComplete(
                    transferId = obj.strictString("transfer_id"),
                    verifiedFiles = obj.strictInt("verified_files"),
                    transferSha256 = obj.strictString("transfer_sha256"),
                    ok = obj.strictBoolean("ok")
                )
                MsgTypeV2.ERROR -> V2FrameBody.Error(
                    errorCode = obj.strictInt("error_code"),
                    symbolicCode = obj.strictString("symbolic_code"),
                    message = obj.strictString("message")
                )
                else -> throw FerrashProtocolV2Exception(FerrashErrorCode.UNEXPECTED_MESSAGE, "Not a JSON frame: $msgType")
            }
        } catch (e: JSONException) {
            throw FerrashProtocolV2Exception(FerrashErrorCode.MALFORMED_FRAME, "Missing/invalid field for $msgType: ${e.message}", e)
        }
    }

    private fun JSONObject.optNullStr(key: String): String? =
        if (!has(key) || isNull(key)) null else optString(key, "").takeIf { it.isNotEmpty() }

    private fun JSONObject.optNullInt(key: String): Int? =
        if (!has(key) || isNull(key)) null else getInt(key)

    private fun JSONObject.optNullLong(key: String): Long? =
        if (!has(key) || isNull(key)) null else getLong(key)

    private fun JSONObject.optStrList(key: String): List<String> {
        val arr = optJSONArray(key) ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "")
                if (s.isNotEmpty()) add(s)
            }
        }
    }

    private fun toHexLower(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) sb.append(String.format(Locale.US, "%02x", b))
        return sb.toString()
    }
}
