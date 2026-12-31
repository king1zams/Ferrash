package com.ferrash.app.transfer

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.os.StatFs
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import androidx.documentfile.provider.DocumentFile
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.domain.SelectedFile
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocolV2Exception
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.util.UUID

/** Abstraksi sumber file streaming (dapat berupa SAF Content URI di Android atau File lokal di test). */
interface TransferFileSource {
    val name: String
    val sizeBytes: Long
    val relativePath: String? get() = null
    fun openInputStream(): InputStream
}

/** Sumber file berbasis `java.io.File` (dipakai untuk unit/integration test). */
class LocalFileSource(
    private val file: File,
    override val name: String = file.name,
    override val relativePath: String? = null
) : TransferFileSource {
    override val sizeBytes: Long
        get() = file.length()

    override fun openInputStream(): InputStream = FileInputStream(file)
}

/** Sumber file berbasis Android Storage Access Framework (`content://` URI). */
class SafFileSource(
    private val context: Context,
    private val uri: Uri,
    override val name: String,
    override val sizeBytes: Long,
    override val relativePath: String? = null
) : TransferFileSource {
    override fun openInputStream(): InputStream {
        return context.contentResolver.openInputStream(uri)
            ?: throw IOException("Tidak dapat membuka file '$name' (akses ditolak atau file dipindahkan).")
    }
}

/** File sementara `.ferrash-<uuid>.part` yang mendukung penulisan baru maupun append saat resume. */
class TempPartHandle(
    val file: File,
    private val keepOnAbort: Boolean = false
) {
    @Volatile
    private var committed = false

    fun openOutputStream(append: Boolean = false): OutputStream =
        BufferedOutputStream(FileOutputStream(file, append), 256 * 1024)

    fun markCommitted() {
        committed = true
    }

    fun abort() {
        if (!committed && !keepOnAbort && file.exists()) {
            file.delete()
        }
        committed = true
    }

    fun forceDelete() {
        if (!committed && file.exists()) {
            file.delete()
        }
        committed = true
    }
}

/**
 * Direct MediaStore target (`IS_PENDING = 1 -> 0`) for non-resumable single-pass Android Downloads writes
 * (fixes V1-09 double-write overhead where platform APIs allow direct streaming without sacrificing integrity).
 */
class DirectMediaStoreHandle(
    private val context: Context,
    val uri: Uri,
    val finalDisplayName: String
) {
    @Volatile
    private var published = false

    fun openOutputStream(): OutputStream {
        val raw = context.contentResolver.openOutputStream(uri)
            ?: throw IOException("Gagal membuka stream MediaStore untuk '$finalDisplayName'.")
        return BufferedOutputStream(raw, 256 * 1024)
    }

    fun publish(): String {
        val publishValues = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
        context.contentResolver.update(uri, publishValues, null, null)
        published = true
        return finalDisplayName
    }

    fun abort() {
        if (!published) {
            runCatching { context.contentResolver.delete(uri, null, null) }
            published = true
        }
    }
}

/** Abstraksi penyimpanan tujuan penerimaan file dengan penanganan konflik, subpath folder, & anti path-traversal. */
interface TransferDestinationStorage {
    fun findExistingConflicts(fileNames: List<String>): List<String>

    fun findExistingConflictsWithPaths(entries: List<Pair<String, String?>>): List<String> =
        findExistingConflicts(entries.map { it.first })

    fun availableFreeBytes(): Long = Long.MAX_VALUE

    /**
     * Returns the UTF-8 byte length of the actual destination base directory path used by this
     * storage backend (MediaStore Downloads/Ferrash, SAF tree path, or concrete directory) for
     * pre-approval `PATH_MAX` validation (T3 / R8).
     */
    fun destinationBasePathByteLength(): Int = 0

    fun checkSufficientStorage(requiredBytes: Long) {
        if (requiredBytes < 0L) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.INSUFFICIENT_STORAGE,
                "Invalid negative transfer size ($requiredBytes B)."
            )
        }
        if (requiredBytes == 0L) return
        if (Long.MAX_VALUE - requiredBytes < STORAGE_SAFETY_MARGIN_BYTES) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.INSUFFICIENT_STORAGE,
                "Requested transfer size overflows storage capacity check."
            )
        }
        val needed = requiredBytes + STORAGE_SAFETY_MARGIN_BYTES
        val free = availableFreeBytes()
        if (free != Long.MAX_VALUE && free < needed) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.INSUFFICIENT_STORAGE,
                "Insufficient storage: need $requiredBytes B, available $free B."
            )
        }
    }

    fun createTempPart(): TempPartHandle

    fun commitTempFile(
        tempPart: TempPartHandle,
        fileName: String,
        resolution: ConflictResolution,
        relativePath: String? = null
    ): String

    /** Optional direct streaming target for MediaStore Downloads (`IS_PENDING = 1`) when applicable. */
    fun openDirectTargetIfSupported(
        fileName: String,
        relativePath: String?,
        resolution: ConflictResolution
    ): DirectMediaStoreHandle? = null

    companion object {
        const val STORAGE_SAFETY_MARGIN_BYTES: Long = 1024L * 1024L
        const val MAX_FOLDER_DEPTH: Int = 20
    }
}

/**
 * Splits a validated `relativePath` (e.g. `"docs/sub/report.pdf"`) into `(parentSegments, leafName)`.
 * Enforces identical safety checks as `src/storage/file_manager.rs` on Windows (V1-02, V1-03).
 */
internal fun parseSafeRelativeSubdirs(
    fileName: String,
    relativePath: String?
): Pair<List<String>, String> {
    if (!ProtocolConstants.isSafeFileName(fileName)) {
        throw FerrashProtocolV2Exception(
            FerrashErrorCode.INVALID_PATH_OR_FILENAME,
            "Unsafe file name rejected: '$fileName'"
        )
    }
    if (relativePath.isNullOrEmpty()) {
        return emptyList<String>() to fileName
    }
    if (!ProtocolConstants.isSafeRelativePath(relativePath)) {
        throw FerrashProtocolV2Exception(
            FerrashErrorCode.INVALID_PATH_OR_FILENAME,
            "Unsafe relative_path rejected: '$relativePath'"
        )
    }
    val segments = relativePath.split('/')
    val leaf = segments.last()
    if (leaf != fileName) {
        throw FerrashProtocolV2Exception(
            FerrashErrorCode.INVALID_PATH_OR_FILENAME,
            "Filename '$fileName' does not match relative_path leaf '$leaf'."
        )
    }
    return segments.dropLast(1) to leaf
}

/**
 * Implementasi penyimpanan berbasis direktori standar (dipakai untuk integration test JVM).
 * Menegakkan aturan keamanan yang identik dengan `src/storage/file_manager.rs` di Ferrash Windows,
 * termasuk pelestarian subfolder `relative_path` dan pencegahan symlink escape.
 */
class DirectoryTransferStorage(
    private val baseDir: File
) : TransferDestinationStorage {

    override fun availableFreeBytes(): Long {
        if (!baseDir.exists()) baseDir.mkdirs()
        return baseDir.usableSpace.takeIf { it > 0L } ?: Long.MAX_VALUE
    }

    override fun destinationBasePathByteLength(): Int {
        return runCatching { baseDir.canonicalPath }.getOrElse { baseDir.absolutePath }
            .toByteArray(Charsets.UTF_8).size
    }

    override fun findExistingConflicts(fileNames: List<String>): List<String> {
        if (!baseDir.exists()) return emptyList()
        return fileNames.filter { name ->
            ProtocolConstants.isSafeFileName(name) && File(baseDir, name).exists()
        }
    }

    override fun findExistingConflictsWithPaths(entries: List<Pair<String, String?>>): List<String> {
        if (!baseDir.exists()) return emptyList()
        val canonicalBase = baseDir.canonicalFile
        val conflicts = mutableListOf<String>()
        for ((name, rel) in entries) {
            val (dirs, leaf) = runCatching { parseSafeRelativeSubdirs(name, rel) }.getOrNull() ?: continue
            var cur = canonicalBase
            for (seg in dirs) {
                cur = File(cur, seg)
            }
            val candidate = File(cur, leaf)
            if (candidate.exists()) {
                conflicts.add(rel ?: name)
            }
        }
        return conflicts
    }

    override fun createTempPart(): TempPartHandle {
        if (!baseDir.exists() && !baseDir.mkdirs()) {
            throw IOException("Tidak dapat menyiapkan direktori tujuan '${baseDir.path}'.")
        }
        val tempFile = File(baseDir.canonicalFile, ".ferrash-${UUID.randomUUID()}.part")
        verifyInsideBase(baseDir.canonicalFile, tempFile)
        return TempPartHandle(tempFile)
    }

    override fun commitTempFile(
        tempPart: TempPartHandle,
        fileName: String,
        resolution: ConflictResolution,
        relativePath: String?
    ): String {
        val (parentSegments, safeLeaf) = try {
            parseSafeRelativeSubdirs(fileName, relativePath)
        } catch (e: Exception) {
            tempPart.abort()
            throw e
        }

        val canonicalBase = baseDir.canonicalFile
        if (!canonicalBase.exists() && !canonicalBase.mkdirs()) {
            tempPart.abort()
            throw IOException("Gagal membuat folder penyimpanan.")
        }

        // Resolve & create every intermediate directory while rejecting symlinks & escapes;
        // track newly created dirs so empty directories are cleaned up if commit fails (F12).
        var targetDir = canonicalBase
        val newlyCreatedDirs = ArrayList<File>()
        try {
            for (seg in parentSegments) {
                val next = File(targetDir, seg)
                if (next.exists() && runCatching { Files.isSymbolicLink(next.toPath()) }.getOrDefault(false)) {
                    tempPart.abort()
                    throw FerrashProtocolV2Exception(
                        FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                        "Symlink directory traversal blocked at segment '$seg'."
                    )
                }
                if (!next.exists()) {
                    if (!next.mkdir()) {
                        tempPart.abort()
                        throw IOException("Gagal membuat subfolder '$seg'.")
                    }
                    newlyCreatedDirs.add(next)
                }
                verifyContainment(canonicalBase, next)
                targetDir = next.canonicalFile
            }

            val target = resolveSafeDestination(targetDir, safeLeaf, resolution)
            verifyContainment(canonicalBase, target)
            if (target.exists() && runCatching { Files.isSymbolicLink(target.toPath()) }.getOrDefault(false)) {
                tempPart.abort()
                throw FerrashProtocolV2Exception(
                    FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                    "Target file is a symbolic link and cannot be overwritten."
                )
            }

            if (target.exists()) {
                if (resolution != ConflictResolution.REPLACE) {
                    tempPart.abort()
                    throw IOException("File '$safeLeaf' sudah ada dan penimpaan dibatalkan.")
                }
                if (!target.delete()) {
                    tempPart.abort()
                    throw IOException("Gagal mengganti file lama '$safeLeaf'.")
                }
            }

            if (!tempPart.file.renameTo(target)) {
                tempPart.file.inputStream().use { input ->
                    target.outputStream().use { output -> input.copyTo(output, 256 * 1024) }
                }
                tempPart.file.delete()
            }
            tempPart.markCommitted()
            return if (parentSegments.isEmpty()) target.name else "${parentSegments.joinToString("/")}/${target.name}"
        } catch (e: Exception) {
            for (dir in newlyCreatedDirs.asReversed()) {
                runCatching {
                    if (dir.isDirectory && dir.list()?.isEmpty() == true) {
                        dir.delete()
                    }
                }
            }
            throw e
        }
    }

    private fun resolveSafeDestination(
        targetDir: File,
        safeName: String,
        resolution: ConflictResolution
    ): File {
        val initial = File(targetDir, safeName)
        if (!initial.exists()) return initial

        return when (resolution) {
            ConflictResolution.REPLACE -> initial
            ConflictResolution.CANCEL -> throw IOException("File '$safeName' sudah ada di folder tujuan.")
            ConflictResolution.RENAME -> {
                val (stem, ext) = splitStemAndExtension(safeName)
                for (counter in 1..9999) {
                    val candidateName = if (ext != null) "$stem ($counter).$ext" else "$stem ($counter)"
                    val candidate = File(targetDir, candidateName)
                    if (!candidate.exists()) return candidate
                }
                throw IOException("Terlalu banyak file duplikat bernama '$safeName'.")
            }
        }
    }

    private fun verifyInsideBase(canonicalBase: File, candidate: File) {
        if (candidate.canonicalFile.parentFile != canonicalBase) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                "Path traversal diblokir untuk '${candidate.name}'."
            )
        }
    }

    private fun verifyContainment(canonicalBase: File, candidate: File) {
        val basePath = canonicalBase.toPath().toAbsolutePath().normalize()
        val targetPath = candidate.canonicalFile.toPath().toAbsolutePath().normalize()
        if (!targetPath.startsWith(basePath)) {
            throw FerrashProtocolV2Exception(
                FerrashErrorCode.INVALID_PATH_OR_FILENAME,
                "Path containment escape blocked for '${candidate.name}'."
            )
        }
    }
}

/**
 * Implementasi penyimpanan aman untuk Android 10+ (API 29+):
 * - Melestarikan struktur subfolder `relative_path` baik pada `MediaStore.Downloads` maupun SAF tree (V1-02).
 * - Menggunakan `noBackupFilesDir/ferrash_incoming` untuk file `.part` yang dapat di-resume agar tidak
 *   dihapus OS saat cache pressure.
 * - Mendukung direct streaming `IS_PENDING = 1 -> 0` ke `MediaStore.Downloads` untuk transfer non-resumable (V1-09).
 * - Mengecek kapasitas penyimpanan via `StatFs` sebelum menerima (E4001).
 */
class AndroidTransferStorage(
    private val context: Context,
    private val customTreeUriProvider: () -> Uri?
) : TransferDestinationStorage {

    private val tempDir: File
        get() = File(context.noBackupFilesDir, "ferrash_incoming").apply { mkdirs() }

    override fun availableFreeBytes(): Long = runCatching {
        val statDir = Environment.getExternalStorageDirectory() ?: context.noBackupFilesDir
        StatFs(statDir.absolutePath).availableBytes
    }.getOrDefault(Long.MAX_VALUE)

    override fun destinationBasePathByteLength(): Int {
        val treeUri = customTreeUriProvider()
        if (treeUri != null) {
            val resolved = runCatching {
                val raw = Uri.decode(treeUri.lastPathSegment ?: treeUri.path ?: treeUri.toString())
                val rel = raw.substringAfter(':', raw).trimStart('/')
                "/storage/emulated/0/$rel"
            }.getOrElse { Uri.decode(treeUri.toString()) }
            return resolved.toByteArray(Charsets.UTF_8).size
        }
        val downloadsPath = runCatching {
            File(
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                "Ferrash"
            ).absolutePath
        }.getOrElse { "/storage/emulated/0/Download/Ferrash" }
        return downloadsPath.toByteArray(Charsets.UTF_8).size
    }

    override fun findExistingConflicts(fileNames: List<String>): List<String> =
        findExistingConflictsWithPaths(fileNames.map { it to null })

    override fun findExistingConflictsWithPaths(entries: List<Pair<String, String?>>): List<String> {
        val treeUri = customTreeUriProvider()
        return if (treeUri != null) {
            findSafConflicts(treeUri, entries)
        } else {
            findMediaStoreConflicts(entries)
        }
    }

    override fun createTempPart(): TempPartHandle {
        val dir = tempDir
        val tempFile = File(dir, ".ferrash-${UUID.randomUUID()}.part")
        return TempPartHandle(tempFile)
    }

    override fun openDirectTargetIfSupported(
        fileName: String,
        relativePath: String?,
        resolution: ConflictResolution
    ): DirectMediaStoreHandle? {
        // Direct streaming only applies to default MediaStore Downloads (not SAF trees).
        if (customTreeUriProvider() != null) return null
        val (parentSegments, safeLeaf) = parseSafeRelativeSubdirs(fileName, relativePath)
        val resolver = context.contentResolver
        val relDir = buildMediaStoreRelativeDir(parentSegments)
        val existingUri = queryMediaStoreFileUri(relDir, safeLeaf)

        val finalName = if (existingUri == null) {
            safeLeaf
        } else {
            when (resolution) {
                ConflictResolution.CANCEL ->
                    throw IOException("File '$safeLeaf' sudah ada di $relDir.")
                ConflictResolution.REPLACE -> {
                    resolver.delete(existingUri, null, null)
                    safeLeaf
                }
                ConflictResolution.RENAME ->
                    findUniqueName(safeLeaf) { queryMediaStoreFileUri(relDir, it) != null }
            }
        }

        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, finalName)
            put(MediaStore.Downloads.MIME_TYPE, guessMimeType(finalName))
            put(MediaStore.Downloads.RELATIVE_PATH, relDir)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }

        val insertedUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
        val label = if (parentSegments.isEmpty()) finalName else "${parentSegments.joinToString("/")}/$finalName"
        return DirectMediaStoreHandle(context, insertedUri, label)
    }

    override fun commitTempFile(
        tempPart: TempPartHandle,
        fileName: String,
        resolution: ConflictResolution,
        relativePath: String?
    ): String {
        val (parentSegments, safeLeaf) = try {
            parseSafeRelativeSubdirs(fileName, relativePath)
        } catch (e: Exception) {
            tempPart.forceDelete()
            throw e
        }
        val treeUri = customTreeUriProvider()
        val savedName = try {
            if (treeUri != null) {
                commitToSafTree(treeUri, tempPart.file, parentSegments, safeLeaf, resolution)
            } else {
                commitToMediaStoreDownloads(tempPart.file, parentSegments, safeLeaf, resolution)
            }
        } finally {
            // Selalu hapus file sementara setelah commit selesai atau bila gagal.
            tempPart.file.delete()
        }
        tempPart.markCommitted()
        return savedName
    }

    private fun buildMediaStoreRelativeDir(parentSegments: List<String>): String {
        val base = "${Environment.DIRECTORY_DOWNLOADS}/${ProtocolConstants.APP_NAME}"
        return if (parentSegments.isEmpty()) {
            "$base/"
        } else {
            "$base/${parentSegments.joinToString("/")}/"
        }
    }

    private fun findSafConflicts(treeUri: Uri, entries: List<Pair<String, String?>>): List<String> {
        val root = DocumentFile.fromTreeUri(context, treeUri) ?: return emptyList()
        val conflicts = mutableListOf<String>()
        for ((name, rel) in entries) {
            val (dirs, leaf) = runCatching { parseSafeRelativeSubdirs(name, rel) }.getOrNull() ?: continue
            var cur: DocumentFile? = root
            for (seg in dirs) {
                cur = cur?.findFile(seg)?.takeIf { it.isDirectory }
                if (cur == null) break
            }
            if (cur?.findFile(leaf) != null) {
                conflicts.add(rel ?: name)
            }
        }
        return conflicts
    }

    private fun commitToSafTree(
        treeUri: Uri,
        sourceFile: File,
        parentSegments: List<String>,
        safeName: String,
        resolution: ConflictResolution
    ): String {
        val rootDir = DocumentFile.fromTreeUri(context, treeUri)
            ?: throw IOException("Folder SAF yang dipilih tidak lagi dapat diakses.")

        var dir = rootDir
        val newlyCreatedDirs = ArrayList<DocumentFile>()
        var createdFile: DocumentFile? = null
        try {
            for (seg in parentSegments) {
                val existingSub = dir.findFile(seg)
                dir = when {
                    existingSub != null && existingSub.isDirectory -> existingSub
                    existingSub == null -> {
                        val made = dir.createDirectory(seg)
                            ?: throw IOException("Tidak dapat membuat subfolder '$seg' di folder SAF.")
                        newlyCreatedDirs.add(made)
                        made
                    }
                    else -> throw IOException("Konflik nama subfolder '$seg' dengan file yang sudah ada.")
                }
            }

            val existing = dir.findFile(safeName)
            val finalName = if (existing == null) {
                safeName
            } else {
                when (resolution) {
                    ConflictResolution.CANCEL ->
                        throw IOException("File '$safeName' sudah ada di folder tujuan.")
                    ConflictResolution.REPLACE -> {
                        existing.delete()
                        safeName
                    }
                    ConflictResolution.RENAME -> findUniqueName(safeName) { dir.findFile(it) != null }
                }
            }

            val mime = guessMimeType(finalName)
            val created = dir.createFile(mime, finalName)
                ?: throw IOException("Tidak dapat membuat file '$finalName' di folder SAF.")
            createdFile = created

            context.contentResolver.openOutputStream(created.uri)?.use { out ->
                FileInputStream(sourceFile).use { input -> input.copyTo(out, 256 * 1024) }
            } ?: throw IOException("Gagal membuka stream penulisan SAF untuk '$finalName'.")

            val resolvedLeaf = created.name ?: finalName
            return if (parentSegments.isEmpty()) resolvedLeaf else "${parentSegments.joinToString("/")}/$resolvedLeaf"
        } catch (e: Exception) {
            runCatching { createdFile?.delete() }
            cleanupEmptySafDirectories(newlyCreatedDirs)
            throw e
        }
    }

    private fun findMediaStoreConflicts(entries: List<Pair<String, String?>>): List<String> {
        val grouped = LinkedHashMap<String, MutableList<Pair<String, String>>>()
        for ((name, rel) in entries) {
            val (dirs, leaf) = runCatching { parseSafeRelativeSubdirs(name, rel) }.getOrNull() ?: continue
            val relDir = buildMediaStoreRelativeDir(dirs)
            grouped.getOrPut(relDir) { mutableListOf() }.add(leaf to (rel ?: name))
        }
        val conflicts = mutableListOf<String>()
        val projection = arrayOf(MediaStore.Downloads.DISPLAY_NAME)
        val selection = "${MediaStore.Downloads.RELATIVE_PATH} = ?"
        for ((relDir, items) in grouped) {
            val existing = HashSet<String>()
            runCatching {
                context.contentResolver.query(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    projection,
                    selection,
                    arrayOf(relDir),
                    null
                )?.use { cursor ->
                    val col = cursor.getColumnIndex(MediaStore.Downloads.DISPLAY_NAME)
                    if (col >= 0) {
                        while (cursor.moveToNext()) {
                            cursor.getString(col)?.let { existing.add(it) }
                        }
                    }
                }
            }
            for ((leaf, display) in items) {
                if (leaf in existing) conflicts.add(display)
            }
        }
        return conflicts
    }

    private fun commitToMediaStoreDownloads(
        sourceFile: File,
        parentSegments: List<String>,
        safeName: String,
        resolution: ConflictResolution
    ): String {
        val resolver = context.contentResolver
        val relativePath = buildMediaStoreRelativeDir(parentSegments)
        val existingUri = queryMediaStoreFileUri(relativePath, safeName)

        val finalName = if (existingUri == null) {
            safeName
        } else {
            when (resolution) {
                ConflictResolution.CANCEL ->
                    throw IOException("File '$safeName' sudah ada di $relativePath.")
                ConflictResolution.REPLACE -> {
                    resolver.delete(existingUri, null, null)
                    safeName
                }
                ConflictResolution.RENAME ->
                    findUniqueName(safeName) { queryMediaStoreFileUri(relativePath, it) != null }
            }
        }

        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, finalName)
            put(MediaStore.Downloads.MIME_TYPE, guessMimeType(finalName))
            put(MediaStore.Downloads.RELATIVE_PATH, relativePath)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }

        val insertedUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("Tidak dapat menyimpan '$finalName' ke $relativePath.")

        try {
            resolver.openOutputStream(insertedUri)?.use { out ->
                FileInputStream(sourceFile).use { input -> input.copyTo(out, 256 * 1024) }
            } ?: throw IOException("Gagal membuka stream penyimpanan untuk '$finalName'.")

            val publish = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
            resolver.update(insertedUri, publish, null, null)
        } catch (e: Exception) {
            resolver.delete(insertedUri, null, null)
            throw e
        }

        return if (parentSegments.isEmpty()) finalName else "${parentSegments.joinToString("/")}/$finalName"
    }

    private fun queryMediaStoreFileUri(relativePath: String, displayName: String): Uri? {
        val projection = arrayOf(MediaStore.Downloads._ID)
        val selection = "${MediaStore.Downloads.RELATIVE_PATH} = ? AND ${MediaStore.Downloads.DISPLAY_NAME} = ?"
        return runCatching {
            context.contentResolver.query(
                MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                projection,
                selection,
                arrayOf(relativePath, displayName),
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val id = cursor.getLong(0)
                    Uri.withAppendedPath(MediaStore.Downloads.EXTERNAL_CONTENT_URI, id.toString())
                } else {
                    null
                }
            }
        }.getOrNull()
    }

    companion object {
        /**
         * Deletes newly created empty SAF directories in reverse depth order on transfer commit failure (R8 / F12).
         * Never removes directories that already existed or still contain files.
         */
        internal fun cleanupEmptySafDirectories(createdDirs: List<DocumentFile>) {
            for (dir in createdDirs.asReversed()) {
                runCatching {
                    if (dir.exists() && dir.isDirectory && dir.listFiles().isEmpty()) {
                        dir.delete()
                    }
                }
            }
        }

        /**
         * Membaca metadata file terpilih dari Android Storage Access Framework (SAF) di background thread.
         * Mempertahankan nama & ekstensi asli sambil memastikan nama aman untuk Windows & Android.
         */
        fun resolveSelectedFileFromUri(context: Context, uri: Uri): SelectedFile? {
            val resolver = context.contentResolver
            var displayName: String? = null
            var sizeBytes: Long = -1L

            resolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0) displayName = cursor.getString(nameIdx)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) sizeBytes = cursor.getLong(sizeIdx)
                }
            }

            if (sizeBytes < 0L) {
                sizeBytes = runCatching {
                    resolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: 0L
                }.getOrDefault(0L).coerceAtLeast(0L)
            }

            val safeName = sanitizeExternalFileName(displayName ?: "file_${UUID.randomUUID().toString().take(6)}")
            val mimeType = resolver.getType(uri)

            return SelectedFile(
                id = "saf-${UUID.randomUUID().toString().take(8)}",
                name = safeName,
                sizeBytes = sizeBytes,
                mimeType = mimeType,
                contentUri = uri.toString()
            )
        }

        fun sanitizeExternalFileName(raw: String): String {
            if (ProtocolConstants.isSafeFileName(raw)) return raw
            val cleaned = buildString(raw.length) {
                var i = 0
                while (i < raw.length) {
                    val cp = raw.codePointAt(i)
                    val charCount = Character.charCount(cp)
                    val isBad = if (charCount == 1) {
                        val ch = raw[i]
                        ch.isISOControl() || ch == '\u0000' || ch in "<>:\"/\\|?*" ||
                            ProtocolConstants.isSpoofingUnicodeChar(ch) ||
                            ProtocolConstants.isDisallowedWhitespace(ch)
                    } else {
                        false
                    }
                    if (isBad) {
                        append('_')
                    } else {
                        appendCodePoint(cp)
                    }
                    i += charCount
                }
            }
                .replace("..", "_")
                .trim(' ', '.')
            val truncated = takeCodePoints(cleaned, ProtocolConstants.MAX_FILE_NAME_CHARS)
            val candidate = truncated.ifEmpty { "file_${UUID.randomUUID().toString().take(6)}" }
            if (ProtocolConstants.isSafeFileName(candidate)) return candidate
            val prefixed = takeCodePoints("file_$candidate", ProtocolConstants.MAX_FILE_NAME_CHARS)
            return if (ProtocolConstants.isSafeFileName(prefixed)) {
                prefixed
            } else {
                "file_${UUID.randomUUID().toString().take(8)}"
            }
        }

        /** Truncates [input] to at most [maxCodePoints] Unicode scalar values without ever splitting a UTF-16 surrogate pair (F12). */
        internal fun takeCodePoints(input: String, maxCodePoints: Int): String {
            if (maxCodePoints <= 0 || input.isEmpty()) return ""
            var cpCount = 0
            var idx = 0
            while (idx < input.length && cpCount < maxCodePoints) {
                val cp = input.codePointAt(idx)
                idx += Character.charCount(cp)
                cpCount++
            }
            return input.substring(0, idx)
        }

        /** Mengumpulkan seluruh file di dalam folder SAF secara rekursif (terbatas kedalaman) beserta path relatifnya. */
        fun resolveSelectedFilesFromFolderUri(context: Context, treeUri: Uri): List<SelectedFile> {
            val root = DocumentFile.fromTreeUri(context, treeUri) ?: return emptyList()
            val rootName = sanitizeExternalFileName(root.name?.takeIf { it.isNotBlank() } ?: "folder")
            val collected = ArrayList<SelectedFile>()
            collectDocumentFiles(root, rootName, depth = 1, out = collected)
            return collected
        }

        private fun collectDocumentFiles(
            dir: DocumentFile,
            relPrefix: String,
            depth: Int,
            out: MutableList<SelectedFile>
        ) {
            if (depth > TransferDestinationStorage.MAX_FOLDER_DEPTH) return
            for (child in dir.listFiles()) {
                val rawName = child.name?.takeIf { it.isNotBlank() } ?: continue
                val safeSegment = sanitizeExternalFileName(rawName)
                val relPath = "$relPrefix/$safeSegment"
                if (child.isDirectory) {
                    collectDocumentFiles(child, relPath, depth + 1, out)
                } else if (child.isFile) {
                    // V1-15 fix: use sanitized safeSegment consistently for both name and relativePath leaf.
                    out.add(
                        SelectedFile(
                            id = "saf-${UUID.randomUUID()}",
                            name = safeSegment,
                            sizeBytes = child.length().coerceAtLeast(0L),
                            mimeType = child.type,
                            contentUri = child.uri.toString(),
                            relativePath = relPath
                        )
                    )
                }
            }
        }

        private fun guessMimeType(fileName: String): String {
            val ext = fileName.substringAfterLast('.', "").lowercase()
            return if (ext.isNotEmpty()) {
                MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
            } else {
                "application/octet-stream"
            }
        }
    }
}

private fun splitStemAndExtension(fileName: String): Pair<String, String?> {
    val dotIdx = fileName.lastIndexOf('.')
    return if (dotIdx > 0 && dotIdx < fileName.lastIndex) {
        fileName.substring(0, dotIdx) to fileName.substring(dotIdx + 1)
    } else {
        fileName to null
    }
}

private fun findUniqueName(safeName: String, existsCheck: (String) -> Boolean): String {
    val (stem, ext) = splitStemAndExtension(safeName)
    for (counter in 1..9999) {
        val candidate = if (ext != null) "$stem ($counter).$ext" else "$stem ($counter)"
        if (!existsCheck(candidate)) return candidate
    }
    throw IOException("Terlalu banyak file duplikat bernama '$safeName'.")
}
