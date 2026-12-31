package com.ferrash.app.transfer

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashProtocolV2Exception
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.ProtocolV2Constants
import com.ferrash.app.network.StrictJson
import com.ferrash.app.network.StrictJson.strictArray
import com.ferrash.app.network.StrictJson.strictInt
import com.ferrash.app.network.StrictJson.strictLong
import com.ferrash.app.network.StrictJson.strictOptArray
import com.ferrash.app.network.StrictJson.strictOptBoolean
import com.ferrash.app.network.StrictJson.strictOptLong
import com.ferrash.app.network.StrictJson.strictOptString
import com.ferrash.app.network.StrictJson.strictString
import com.ferrash.app.network.StrictJson.strictStringList
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Composite key binding a transfer ID strictly to an authenticated peer certificate fingerprint
 * (fixes V1-04 sender-chosen transfer_id collisions).
 */
data class CompositeTransferKey(
    val peerFingerprint: String,
    val transferId: String
) {
    val normalizedPeerFp: String = peerFingerprint.uppercase(Locale.US)

    fun asKeyString(): String = "$normalizedPeerFp:$transferId"
}

data class ResumeFileEntry(
    val fileIndex: Int,
    val name: String,
    val relativePath: String?,
    val expectedSize: Long,
    val tempPartPath: String,
    val completed: Boolean = false,
    val savedLabel: String? = null,
    val fileSha256: String? = null
)

data class ResumeSessionRecord(
    val peerFingerprint: String,
    val transferId: String,
    val resumeToken: String,
    val manifestSha256: String,
    val conflictResolution: ConflictResolution,
    val createdAtUnix: Long,
    val expiresAtUnix: Long,
    val files: List<ResumeFileEntry>
) {
    fun compositeKey(): CompositeTransferKey = CompositeTransferKey(peerFingerprint, transferId)
}

data class VerifiedResumePrefix(
    val record: ResumeSessionRecord,
    val fileEntry: ResumeFileEntry,
    val resumeOffset: Long,
    val prefixSha256: String,
    val prefixHasher: MessageDigest
)

/** RAII lock preventing simultaneous resume attempts for the same `(peerFp, transferId)` (`E5004`). */
class ResumeLockGuard internal constructor(
    private val activeLocks: MutableSet<String>,
    private val keyString: String
) : AutoCloseable {
    override fun close() {
        activeLocks.remove(keyString)
    }
}

/**
 * Cryptographically authenticated, persisted receiver-side resume store for Ferrash Protocol v2.
 * Mirrors `src/network/resume.rs` on Windows:
 * - Keyed by `(authenticated_peer_fingerprint, transfer_id)`
 * - 256-bit CSPRNG hex token verified in constant time (`E5003`)
 * - 24-hour TTL (`E5005`) and bounded max 16 sessions
 * - Exclusive per-session resume lock (`E5004`)
 * - Real SHA-256 prefix verification over `.part` on disk (`E5007`)
 * - Invalidated immediately on peer revocation (`E2004`)
 */
class ResumeStore(
    private val storeDir: File
) {
    private val lock = Any()
    private val sessions = LinkedHashMap<String, ResumeSessionRecord>()
    private val activeResumes = ConcurrentHashMap.newKeySet<String>()
    private val metaFile = File(storeDir, "resume_sessions.json")

    init {
        storeDir.mkdirs()
        loadFromDisk()
        purgeExpired()
    }

    fun tempPartDir(): File = File(storeDir, "parts").apply { mkdirs() }

    fun createSession(
        peerFingerprint: String,
        transferId: String,
        manifestSha256: String,
        conflictResolution: ConflictResolution,
        fileSpecs: List<Triple<Int, String, Pair<String?, Long>>>,
        ttlSeconds: Long = DEFAULT_RESUME_TTL_SECONDS
    ): ResumeSessionRecord {
        synchronized(lock) {
            purgeExpiredLocked()
            while (sessions.size >= MAX_RESUMABLE_SESSIONS) {
                val oldestKey = sessions.entries.minByOrNull { it.value.createdAtUnix }?.key ?: break
                val evicted = sessions.remove(oldestKey)
                evicted?.files?.forEach { safeDeletePartFile(it.tempPartPath) }
            }

            val now = currentUnixSeconds()
            val normFp = peerFingerprint.uppercase(Locale.US)
            val partDir = tempPartDir()
            val safePrefix = transferId.filter { it.isLetterOrDigit() || it == '-' || it == '_' }.take(32)
            val entries = fileSpecs.map { (idx, name, relAndSize) ->
                val partFile = File(partDir, ".ferrash-${safePrefix}-$idx-${FerrashTls.generateCsprngHex256().take(12)}.part")
                ResumeFileEntry(
                    fileIndex = idx,
                    name = name,
                    relativePath = relAndSize.first,
                    expectedSize = relAndSize.second,
                    tempPartPath = partFile.absolutePath,
                    completed = false
                )
            }

            val record = ResumeSessionRecord(
                peerFingerprint = normFp,
                transferId = transferId,
                resumeToken = FerrashTls.generateCsprngHex256(),
                manifestSha256 = manifestSha256.lowercase(Locale.US),
                conflictResolution = conflictResolution,
                createdAtUnix = now,
                expiresAtUnix = now + ttlSeconds,
                files = entries
            )
            sessions[record.compositeKey().asKeyString()] = record
            persistLocked()
            return record
        }
    }

    fun acquireResumeLock(key: CompositeTransferKey): ResumeLockGuard {
        val k = key.asKeyString()
        if (!activeResumes.add(k)) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.RESUME_IN_PROGRESS,
                "A resume attempt is already active for this transfer."
            )
        }
        return ResumeLockGuard(activeResumes, k)
    }

    fun validateAndHashPartial(
        key: CompositeTransferKey,
        providedToken: String,
        providedManifestSha256: String,
        fileIndex: Int,
        expectedSizeBytes: Long,
        peerRevoked: Boolean
    ): VerifiedResumePrefix {
        if (peerRevoked) {
            discardSession(key, deletePartFiles = true)
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.TRUST_REVOKED,
                "Peer trust was revoked; resume denied."
            )
        }

        val record: ResumeSessionRecord
        val fileEntry: ResumeFileEntry
        synchronized(lock) {
            val found = sessions[key.asKeyString()]
                ?: throw FerrashProtocolV2Exception(
                    FerrashErrorCode.RESUME_TOKEN_INVALID,
                    "Unknown or expired resume session."
                )

            if (!FerrashTls.constantTimeEquals(found.resumeToken, providedToken)) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.RESUME_TOKEN_INVALID,
                    "Invalid resume token."
                )
            }

            if (currentUnixSeconds() > found.expiresAtUnix) {
                sessions.remove(key.asKeyString())
                found.files.forEach { safeDeletePartFile(it.tempPartPath) }
                persistLocked()
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.RESUME_EXPIRED,
                    "Resume session has expired."
                )
            }

            if (!found.manifestSha256.equals(providedManifestSha256, ignoreCase = true)) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.RESUME_MANIFEST_MISMATCH,
                    "Manifest SHA-256 mismatch during resume."
                )
            }

            val entry = found.files.firstOrNull { it.fileIndex == fileIndex }
                ?: throw FerrashProtocolV2Exception(
                    FerrashErrorCode.RESUME_MANIFEST_MISMATCH,
                    "File index $fileIndex not present in resume manifest."
                )
            if (entry.completed) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.DUPLICATE_TRANSFER,
                    "File index $fileIndex is already completed."
                )
            }
            if (entry.expectedSize != expectedSizeBytes) {
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.RESUME_MANIFEST_MISMATCH,
                    "File size mismatch during resume."
                )
            }
            record = found
            fileEntry = entry
        }

        if (!validatePartPath(fileEntry.tempPartPath)) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.RESUME_MANIFEST_MISMATCH,
                "Persisted resume partial path failed containment validation."
            )
        }
        val partFile = File(fileEntry.tempPartPath)
        if (!partFile.exists() || !partFile.isFile) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.RESUME_PREFIX_MISMATCH,
                "Partial file is missing on disk."
            )
        }
        val resumeOffset = partFile.length()
        if (resumeOffset <= 0L || resumeOffset > expectedSizeBytes) {
            if (resumeOffset > expectedSizeBytes) {
                safeDeletePartFile(fileEntry.tempPartPath)
            }
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.RESUME_PREFIX_MISMATCH,
                "Invalid resume offset ($resumeOffset B) for expected file size ($expectedSizeBytes B)."
            )
        }

        val hasher = MessageDigest.getInstance("SHA-256")
        if (resumeOffset > 0L) {
            val buf = ByteArray(64 * 1024)
            var remaining = resumeOffset
            BufferedInputStream(FileInputStream(partFile), 64 * 1024).use { fis ->
                while (remaining > 0L) {
                    val toRead = minOf(buf.size.toLong(), remaining).toInt()
                    val n = fis.read(buf, 0, toRead)
                    if (n <= 0) {
                        throw FerrashProtocolV2Exception(
                            FerrashErrorCode.RESUME_PREFIX_MISMATCH,
                            "Partial file truncated while computing prefix SHA-256."
                        )
                    }
                    hasher.update(buf, 0, n)
                    remaining -= n
                }
            }
        }
        val cloned = hasher.clone() as MessageDigest
        val prefixHex = digestToHexLower(cloned.digest())

        return VerifiedResumePrefix(
            record = record,
            fileEntry = fileEntry,
            resumeOffset = resumeOffset,
            prefixSha256 = prefixHex,
            prefixHasher = hasher
        )
    }

    fun markFileCompleted(
        key: CompositeTransferKey,
        fileIndex: Int,
        savedLabel: String,
        fileSha256: String
    ): ResumeSessionRecord? {
        synchronized(lock) {
            val existing = sessions[key.asKeyString()] ?: return null
            val updatedFiles = existing.files.map { f ->
                if (f.fileIndex == fileIndex) {
                    f.copy(completed = true, savedLabel = savedLabel, fileSha256 = fileSha256)
                } else {
                    f
                }
            }
            val updated = existing.copy(files = updatedFiles)
            sessions[key.asKeyString()] = updated
            persistLocked()
            return updated
        }
    }

    fun discardSession(key: CompositeTransferKey, deletePartFiles: Boolean) {
        synchronized(lock) {
            val removed = sessions.remove(key.asKeyString())
            if (deletePartFiles) {
                removed?.files?.filterNot { it.completed }?.forEach {
                    safeDeletePartFile(it.tempPartPath)
                }
            }
            persistLocked()
        }
    }

    fun invalidatePeer(peerFingerprint: String) {
        val norm = peerFingerprint.uppercase(Locale.US)
        synchronized(lock) {
            val toRemove = sessions.filterValues { it.peerFingerprint == norm }.keys.toList()
            for (k in toRemove) {
                val removed = sessions.remove(k)
                removed?.files?.filterNot { it.completed }?.forEach {
                    safeDeletePartFile(it.tempPartPath)
                }
            }
            if (toRemove.isNotEmpty()) {
                persistLocked()
            }
        }
    }

    fun purgeExpired() {
        synchronized(lock) {
            if (purgeExpiredLocked()) {
                persistLocked()
            }
        }
    }

    fun getSession(key: CompositeTransferKey): ResumeSessionRecord? = synchronized(lock) {
        sessions[key.asKeyString()]
    }

    fun forceExpireForTest(key: CompositeTransferKey) {
        synchronized(lock) {
            val existing = sessions[key.asKeyString()] ?: return
            sessions[key.asKeyString()] = existing.copy(expiresAtUnix = currentUnixSeconds() - 10L)
            persistLocked()
        }
    }

    private fun purgeExpiredLocked(): Boolean {
        val now = currentUnixSeconds()
        val expiredKeys = sessions.filterValues { now > it.expiresAtUnix }.keys.toList()
        for (k in expiredKeys) {
            val removed = sessions.remove(k)
            removed?.files?.filterNot { it.completed }?.forEach {
                safeDeletePartFile(it.tempPartPath)
            }
        }
        return expiredKeys.isNotEmpty()
    }

    /**
     * Verifies that a persisted `.part` path resolves strictly inside `tempPartDir()`,
     * matches the reserved `.ferrash-*.part` pattern, and is not a symlink (F10).
     */
    fun validatePartPath(rawPath: String): Boolean {
        if (rawPath.isBlank()) return false
        return runCatching {
            val partDir = tempPartDir().canonicalFile
            val file = File(rawPath)
            if (!file.isAbsolute) return@runCatching false
            if (!ProtocolConstants.isReservedFerrashTempName(file.name)) return@runCatching false
            if (file.exists() && Files.isSymbolicLink(file.toPath())) return@runCatching false
            val canonical = file.canonicalFile
            val basePath = partDir.toPath().toAbsolutePath().normalize()
            val targetPath = canonical.toPath().toAbsolutePath().normalize()
            targetPath.parent == basePath && targetPath.startsWith(basePath)
        }.getOrDefault(false)
    }

    private fun safeDeletePartFile(rawPath: String) {
        if (!validatePartPath(rawPath)) return
        runCatching {
            val f = File(rawPath)
            if (f.exists() && f.isFile && !Files.isSymbolicLink(f.toPath())) {
                f.delete()
            }
        }
    }

    private fun validateLoadedSession(rec: ResumeSessionRecord): Boolean {
        if (runCatching { FerrashProtocol.validateDeviceId(rec.transferId) }.isFailure) return false
        if (rec.peerFingerprint.isBlank() || rec.peerFingerprint.length > 128) return false
        if (runCatching { FerrashProtocol.validateSha256Hex(rec.resumeToken) }.isFailure) return false
        if (runCatching { FerrashProtocol.validateSha256Hex(rec.manifestSha256) }.isFailure) return false
        if (rec.createdAtUnix > rec.expiresAtUnix) return false
        if (rec.files.isEmpty() || rec.files.size > ProtocolV2Constants.MAX_FILES_PER_TRANSFER_V2) return false
        val seen = HashSet<Int>(rec.files.size)
        var total = 0L
        for (f in rec.files) {
            if (f.fileIndex < 0 || !seen.add(f.fileIndex)) return false
            if (!ProtocolConstants.isSafeFileName(f.name)) return false
            if (f.relativePath != null && !ProtocolConstants.isSafeRelativePath(f.relativePath)) return false
            if (f.expectedSize < 0L || f.expectedSize > ProtocolConstants.MAX_FILE_SIZE_BYTES) return false
            if (Long.MAX_VALUE - total < f.expectedSize) return false
            total += f.expectedSize
            if (!validatePartPath(f.tempPartPath)) return false
        }
        return true
    }

    private fun loadFromDisk() {
        if (!metaFile.exists()) return
        runCatching {
            val root = StrictJson.parseObject(metaFile.readText(Charsets.UTF_8))
            val arr = root.strictOptArray("sessions") ?: return
            for (i in 0 until arr.length()) {
                val rec = runCatching {
                    val obj = arr.getJSONObject(i)
                    val filesArr = obj.strictArray("files")
                    val files = ArrayList<ResumeFileEntry>(filesArr.length())
                    for (j in 0 until filesArr.length()) {
                        val f = filesArr.getJSONObject(j)
                        files.add(
                            ResumeFileEntry(
                                fileIndex = f.strictInt("file_index"),
                                name = f.strictString("name"),
                                relativePath = f.strictOptString("relative_path"),
                                expectedSize = f.strictLong("expected_size"),
                                tempPartPath = f.strictString("temp_part_path"),
                                completed = f.strictOptBoolean("completed", false),
                                savedLabel = f.strictOptString("saved_label"),
                                fileSha256 = f.strictOptString("file_sha256")
                            )
                        )
                    }
                    ResumeSessionRecord(
                        peerFingerprint = obj.strictString("peer_fingerprint"),
                        transferId = obj.strictString("transfer_id"),
                        resumeToken = obj.strictString("resume_token"),
                        manifestSha256 = obj.strictString("manifest_sha256"),
                        conflictResolution = runCatching {
                            ConflictResolution.valueOf(obj.strictOptString("conflict_resolution") ?: "RENAME")
                        }.getOrDefault(ConflictResolution.RENAME),
                        createdAtUnix = obj.strictLong("created_at_unix"),
                        expiresAtUnix = obj.strictLong("expires_at_unix"),
                        files = files
                    )
                }.getOrNull() ?: continue
                if (validateLoadedSession(rec)) {
                    sessions[rec.compositeKey().asKeyString()] = rec
                }
            }
        }
    }

    private fun persistLocked() {
        runCatching {
            storeDir.mkdirs()
            val arr = JSONArray()
            for (rec in sessions.values) {
                val fArr = JSONArray()
                for (f in rec.files) {
                    fArr.put(
                        JSONObject().apply {
                            put("file_index", f.fileIndex)
                            put("name", f.name)
                            if (f.relativePath != null) put("relative_path", f.relativePath)
                            put("expected_size", f.expectedSize)
                            put("temp_part_path", f.tempPartPath)
                            put("completed", f.completed)
                            if (f.savedLabel != null) put("saved_label", f.savedLabel)
                            if (f.fileSha256 != null) put("file_sha256", f.fileSha256)
                        }
                    )
                }
                arr.put(
                    JSONObject().apply {
                        put("peer_fingerprint", rec.peerFingerprint)
                        put("transfer_id", rec.transferId)
                        put("resume_token", rec.resumeToken)
                        put("manifest_sha256", rec.manifestSha256)
                        put("conflict_resolution", rec.conflictResolution.name)
                        put("created_at_unix", rec.createdAtUnix)
                        put("expires_at_unix", rec.expiresAtUnix)
                        put("files", fArr)
                    }
                )
            }
            val bytes = JSONObject().put("sessions", arr).toString().toByteArray(Charsets.UTF_8)
            val tmp = File(storeDir, "resume_sessions.json.tmp")
            FileOutputStream(tmp).use { it.write(bytes) }
            tmp.setReadable(false, false)
            tmp.setReadable(true, true)
            tmp.setWritable(false, false)
            tmp.setWritable(true, true)
            if (!tmp.renameTo(metaFile)) {
                tmp.copyTo(metaFile, overwrite = true)
                tmp.delete()
            }
        }
    }

    companion object {
        const val DEFAULT_RESUME_TTL_SECONDS: Long = 24L * 60L * 60L
        const val MAX_RESUMABLE_SESSIONS: Int = 16

        fun currentUnixSeconds(): Long = System.currentTimeMillis() / 1000L

        /**
         * Reads exact `[0, offsetBytes)` from [input] while computing SHA-256, returning both the
         * hex prefix digest AND the live [MessageDigest] positioned at `offsetBytes`.
         */
        fun computeStreamPrefixSha256(
            input: InputStream,
            offsetBytes: Long
        ): Pair<String, MessageDigest> {
            val hasher = MessageDigest.getInstance("SHA-256")
            if (offsetBytes > 0L) {
                val buf = ByteArray(64 * 1024)
                var remaining = offsetBytes
                while (remaining > 0L) {
                    val toRead = minOf(buf.size.toLong(), remaining).toInt()
                    val n = input.read(buf, 0, toRead)
                    if (n <= 0) {
                        throw FerrashProtocolV2Exception(
                            FerrashErrorCode.RESUME_PREFIX_MISMATCH,
                            "Source file shorter than resume offset ($offsetBytes B)."
                        )
                    }
                    hasher.update(buf, 0, n)
                    remaining -= n
                }
            }
            val snapshot = (hasher.clone() as MessageDigest).digest()
            return digestToHexLower(snapshot) to hasher
        }
    }
}

enum class OutboundResumeStatus {
    TRANSFERRING,
    PAUSED,
    INTERRUPTED,
    RESUMING
}

data class PersistedOutboundFile(
    val fileIndex: Int,
    val sourceUriOrPath: String,
    val isContentUri: Boolean,
    val name: String,
    val relativePath: String?,
    val expectedSize: Long,
    val completed: Boolean = false
)

/**
 * Crash-safe persisted sender-side resume session matching Windows `PersistedOutboundResume`.
 */
data class PersistedOutboundResume(
    val transferId: String,
    val resumeToken: String,
    val manifestSha256: String,
    val targetDeviceId: String?,
    val targetHost: String,
    val candidateIps: List<String>,
    val targetPort: Int,
    val targetName: String,
    val expectedFingerprint: String?,
    val files: List<PersistedOutboundFile>,
    val transferredBytes: Long,
    val totalBytes: Long,
    val status: OutboundResumeStatus,
    val createdAtUnix: Long,
    val updatedAtUnix: Long,
    val expiresAtUnix: Long,
    val lastError: String? = null
) {
    fun isExpiredAt(nowUnix: Long): Boolean = nowUnix > expiresAtUnix

    fun nextUncompletedFileIndex(): Int? = files.firstOrNull { !it.completed }?.fileIndex

    fun summaryName(): String = when (files.size) {
        0 -> "Transfer"
        1 -> files.first().name
        else -> "${files.first().name} (+${files.size - 1} more)"
    }
}

/**
 * Atomic crash-safe persistence store for Android sender-side resumable transfers.
 */
class OutboundResumeStore(
    private val storeDir: File
) {
    private val lock = Any()
    private val metaFile = File(storeDir, "outbound_resumes.json")

    init {
        storeDir.mkdirs()
    }

    fun upsert(record: PersistedOutboundResume) {
        synchronized(lock) {
            val now = ResumeStore.currentUnixSeconds()
            val all = readAllLocked()
                .filter { !it.isExpiredAt(now) && it.transferId != record.transferId }
                .toMutableList()
            all.add(record)
            if (all.size > ResumeStore.MAX_RESUMABLE_SESSIONS) {
                all.sortBy { it.updatedAtUnix }
                while (all.size > ResumeStore.MAX_RESUMABLE_SESSIONS) all.removeAt(0)
            }
            writeAllLocked(all)
        }
    }

    fun updateState(
        transferId: String,
        transferredBytes: Long,
        completedFileIndex: Int?,
        status: OutboundResumeStatus,
        lastError: String?
    ) {
        synchronized(lock) {
            val all = readAllLocked().toMutableList()
            val idx = all.indexOfFirst { it.transferId == transferId }
            if (idx < 0) return
            val cur = all[idx]
            val updatedFiles = if (completedFileIndex != null) {
                cur.files.map { f -> if (f.fileIndex == completedFileIndex) f.copy(completed = true) else f }
            } else {
                cur.files
            }
            all[idx] = cur.copy(
                transferredBytes = maxOf(cur.transferredBytes, transferredBytes).coerceAtMost(cur.totalBytes),
                files = updatedFiles,
                status = status,
                updatedAtUnix = ResumeStore.currentUnixSeconds(),
                lastError = lastError
            )
            writeAllLocked(all)
        }
    }

    fun get(transferId: String): PersistedOutboundResume? = synchronized(lock) {
        val now = ResumeStore.currentUnixSeconds()
        readAllLocked().firstOrNull { it.transferId == transferId && !it.isExpiredAt(now) }
    }

    fun remove(transferId: String) {
        synchronized(lock) {
            val all = readAllLocked()
            val filtered = all.filterNot { it.transferId == transferId }
            if (filtered.size != all.size) {
                writeAllLocked(filtered)
            }
        }
    }

    fun loadRecoveredSessions(): List<PersistedOutboundResume> = synchronized(lock) {
        val now = ResumeStore.currentUnixSeconds()
        val raw = readAllLocked()
        var dirty = false
        val recovered = raw.filter { !it.isExpiredAt(now) }.map { rec ->
            if (rec.status == OutboundResumeStatus.TRANSFERRING || rec.status == OutboundResumeStatus.RESUMING) {
                dirty = true
                rec.copy(status = OutboundResumeStatus.INTERRUPTED, updatedAtUnix = now)
            } else {
                rec
            }
        }
        if (dirty || recovered.size != raw.size) {
            writeAllLocked(recovered)
        }
        recovered
    }

    private fun validateLoadedOutbound(rec: PersistedOutboundResume): Boolean {
        if (runCatching { FerrashProtocol.validateDeviceId(rec.transferId) }.isFailure) return false
        if (runCatching { FerrashProtocol.validateSha256Hex(rec.resumeToken) }.isFailure) return false
        if (runCatching { FerrashProtocol.validateSha256Hex(rec.manifestSha256) }.isFailure) return false
        if (rec.targetHost.isBlank() || !ProtocolConstants.isValidPort(rec.targetPort)) return false
        if (rec.createdAtUnix > rec.expiresAtUnix) return false
        if (rec.files.isEmpty() || rec.files.size > ProtocolV2Constants.MAX_FILES_PER_TRANSFER_V2) return false
        val seen = HashSet<Int>(rec.files.size)
        var total = 0L
        for (f in rec.files) {
            if (f.fileIndex < 0 || !seen.add(f.fileIndex)) return false
            if (!ProtocolConstants.isSafeFileName(f.name)) return false
            if (f.relativePath != null && !ProtocolConstants.isSafeRelativePath(f.relativePath)) return false
            if (f.expectedSize < 0L || f.expectedSize > ProtocolConstants.MAX_FILE_SIZE_BYTES) return false
            if (Long.MAX_VALUE - total < f.expectedSize) return false
            total += f.expectedSize
        }
        return rec.totalBytes == total && rec.transferredBytes in 0L..total
    }

    private fun readAllLocked(): List<PersistedOutboundResume> {
        if (!metaFile.exists()) return emptyList()
        return runCatching {
            val root = StrictJson.parseObject(metaFile.readText(Charsets.UTF_8))
            val arr = root.strictOptArray("outbound") ?: return emptyList()
            buildList {
                for (i in 0 until arr.length()) {
                    val rec = runCatching {
                        val obj = arr.getJSONObject(i)
                        val fArr = obj.strictArray("files")
                        val files = buildList {
                            for (j in 0 until fArr.length()) {
                                val f = fArr.getJSONObject(j)
                                add(
                                    PersistedOutboundFile(
                                        fileIndex = f.strictInt("file_index"),
                                        sourceUriOrPath = f.strictString("source"),
                                        isContentUri = f.strictOptBoolean("is_content_uri", false),
                                        name = f.strictString("name"),
                                        relativePath = f.strictOptString("relative_path"),
                                        expectedSize = f.strictLong("expected_size"),
                                        completed = f.strictOptBoolean("completed", false)
                                    )
                                )
                            }
                        }
                        val cands = obj.strictStringList("candidate_ips")
                        val st = runCatching {
                            OutboundResumeStatus.valueOf(obj.strictOptString("status") ?: "INTERRUPTED")
                        }.getOrDefault(OutboundResumeStatus.INTERRUPTED)
                        PersistedOutboundResume(
                            transferId = obj.strictString("transfer_id"),
                            resumeToken = obj.strictString("resume_token"),
                            manifestSha256 = obj.strictString("manifest_sha256"),
                            targetDeviceId = obj.strictOptString("target_device_id"),
                            targetHost = obj.strictString("target_host"),
                            candidateIps = cands,
                            targetPort = obj.strictInt("target_port"),
                            targetName = obj.strictString("target_name"),
                            expectedFingerprint = obj.strictOptString("expected_fingerprint"),
                            files = files,
                            transferredBytes = obj.strictOptLong("transferred_bytes") ?: 0L,
                            totalBytes = obj.strictLong("total_bytes"),
                            status = st,
                            createdAtUnix = obj.strictOptLong("created_at_unix") ?: 0L,
                            updatedAtUnix = obj.strictOptLong("updated_at_unix") ?: 0L,
                            expiresAtUnix = obj.strictOptLong("expires_at_unix") ?: 0L,
                            lastError = obj.strictOptString("last_error")
                        )
                    }.getOrNull() ?: continue
                    if (validateLoadedOutbound(rec)) {
                        add(rec)
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun writeAllLocked(records: List<PersistedOutboundResume>) {
        runCatching {
            storeDir.mkdirs()
            val arr = JSONArray()
            for (rec in records) {
                val fArr = JSONArray()
                for (f in rec.files) {
                    fArr.put(
                        JSONObject().apply {
                            put("file_index", f.fileIndex)
                            put("source", f.sourceUriOrPath)
                            put("is_content_uri", f.isContentUri)
                            put("name", f.name)
                            if (f.relativePath != null) put("relative_path", f.relativePath)
                            put("expected_size", f.expectedSize)
                            put("completed", f.completed)
                        }
                    )
                }
                val cArr = JSONArray()
                for (c in rec.candidateIps) cArr.put(c)
                arr.put(
                    JSONObject().apply {
                        put("transfer_id", rec.transferId)
                        put("resume_token", rec.resumeToken)
                        put("manifest_sha256", rec.manifestSha256)
                        if (rec.targetDeviceId != null) put("target_device_id", rec.targetDeviceId)
                        put("target_host", rec.targetHost)
                        put("candidate_ips", cArr)
                        put("target_port", rec.targetPort)
                        put("target_name", rec.targetName)
                        if (rec.expectedFingerprint != null) put("expected_fingerprint", rec.expectedFingerprint)
                        put("files", fArr)
                        put("transferred_bytes", rec.transferredBytes)
                        put("total_bytes", rec.totalBytes)
                        put("status", rec.status.name)
                        put("created_at_unix", rec.createdAtUnix)
                        put("updated_at_unix", rec.updatedAtUnix)
                        put("expires_at_unix", rec.expiresAtUnix)
                        if (rec.lastError != null) put("last_error", rec.lastError)
                    }
                )
            }
            val bytes = JSONObject().put("outbound", arr).toString().toByteArray(Charsets.UTF_8)
            val tmp = File(storeDir, "outbound_resumes.json.tmp")
            FileOutputStream(tmp).use { it.write(bytes) }
            tmp.setReadable(false, false)
            tmp.setReadable(true, true)
            tmp.setWritable(false, false)
            tmp.setWritable(true, true)
            if (!tmp.renameTo(metaFile)) {
                tmp.copyTo(metaFile, overwrite = true)
                tmp.delete()
            }
        }
    }
}
