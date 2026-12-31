package com.ferrash.app.network

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import com.ferrash.app.domain.ProtocolConstants
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Lapisan transport keamanan TLS 1.3 untuk Ferrash Android.
 *
 * Kompatibel 100% dengan `src/network/tls.rs` di Ferrash Windows:
 * - Hanya mengizinkan protokol TLSv1.3.
 * - Menggunakan sertifikat self-signed X.509v3 ECDSA P-256 persisten dengan SAN `ferrash.local`.
 * - Mendukung optional mutual TLS (`wantClientAuth = true`) sehingga server dapat mengautentikasi
 *   identitas kriptografis pengirim untuk Auto Accept tanpa memutus klien lama.
 */
/** Error penyimpanan identitas TLS persisten — tidak pernah menimpa file korup secara diam-diam. */
sealed class IdentityStorageException(message: String, cause: Throwable? = null) :
    Exception(message, cause) {
    class Corrupted(message: String, cause: Throwable? = null) :
        IdentityStorageException(message, cause)

    class Inaccessible(message: String, cause: Throwable? = null) :
        IdentityStorageException(message, cause)

    /** AndroidKeyStore tidak tersedia atau gagal membungkus kunci — menolak fallback plaintext diam-diam (F7). */
    class KeystoreUnavailable(message: String, cause: Throwable? = null) :
        IdentityStorageException(message, cause)
}

/** Abstraksi pembungkus kunci at-rest (default: AndroidKeyStore AES-256-GCM; dapat disuntikkan pada unit test). */
interface IdentityKeyWrapper {
    fun isAvailable(): Boolean
    fun wrap(plaintext: ByteArray): ByteArray
    fun unwrap(blob: ByteArray): ByteArray
}

data class TlsIdentity(
    val serverSocketFactory: SSLServerSocketFactory,
    val keyManagers: Array<KeyManager>,
    val fingerprintHex: String,
    val shortCode: String,
    val certificate: X509Certificate
)

data class TlsClientConnection(
    val socket: SSLSocket,
    val peerFingerprintHex: String?,
    val negotiatedAlpn: String = ""
)

object FerrashTls {
    const val TLS_PROTOCOL = "TLSv1.3"
    const val FERRASH_SNI_HOST = "ferrash.local"
    private const val KEYSTORE_ALIAS = "ferrash"
    private const val ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val WRAP_KEY_ALIAS = "ferrash_identity_wrap_v2"
    private const val ENCRYPTED_MAGIC = "FRSHK2"
    private const val GCM_IV_LEN = 12
    private const val GCM_TAG_BITS = 128
    private const val DEFAULT_CERT_VALIDITY_MS = 5L * 365L * 24L * 60L * 60L * 1000L

    /** Generates a 256-bit cryptographically secure random hex token (64 lowercase chars). */
    fun generateCsprngHex256(): String {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        val sb = StringBuilder(64)
        for (b in bytes) sb.append(String.format(Locale.US, "%02x", b))
        return sb.toString()
    }

    /** Constant-time byte/string comparison to avoid timing side-channels on resume tokens. */
    fun constantTimeEquals(a: String, b: String): Boolean {
        val ba = a.toByteArray(Charsets.UTF_8)
        val bb = b.toByteArray(Charsets.UTF_8)
        return MessageDigest.isEqual(ba, bb)
    }

    private object AndroidKeyStoreWrapper : IdentityKeyWrapper {
        override fun isAvailable(): Boolean = isAndroidKeyStoreAvailable()
        override fun wrap(plaintext: ByteArray): ByteArray = wrapWithAndroidKeyStore(plaintext)
        override fun unwrap(blob: ByteArray): ByteArray = unwrapWithAndroidKeyStore(blob)
    }

    private fun isRunningOnAndroidRuntime(): Boolean = try {
        Build.VERSION.SDK_INT > 0
    } catch (_: Throwable) {
        false
    }

    private fun logErrorSafe(msg: String, err: Throwable? = null) {
        try {
            if (err != null) Log.e("FerrashTls", msg, err) else Log.e("FerrashTls", msg)
        } catch (_: Throwable) {
            // Host JVM unit tests may not stub android.util.Log.
        }
    }

    /**
     * Memuat identitas TLS persisten (terenkripsi AndroidKeyStore AES-256-GCM pada perangkat Android,
     * dengan migrasi aman satu kali dari `ferrash_identity.p12` lama), atau membuatnya sekali pada first launch.
     *
     * Fail-closed (F7): pada runtime Android (`requireEncryption = true`), pembuatan/reset identitas baru
     * TIDAK PERNAH jatuh kembali secara diam-diam ke file PKCS12 plaintext bila AndroidKeyStore gagal.
     */
    fun loadOrGenerateIdentity(
        deviceId: String,
        keyStoreFile: File,
        requireEncryption: Boolean = isRunningOnAndroidRuntime(),
        keyWrapper: IdentityKeyWrapper = AndroidKeyStoreWrapper,
        onLegacyMigrationWarning: ((String) -> Unit)? = null
    ): TlsIdentity {
        val encFile = File(keyStoreFile.parentFile, "${keyStoreFile.name}.enc")
        val hasEnc = encFile.exists()
        val hasLegacy = keyStoreFile.exists()

        if (hasEnc) {
            if (!encFile.canRead()) {
                throw IdentityStorageException.Inaccessible("Encrypted TLS identity is not readable: ${encFile.name}")
            }
            val identity = try {
                val blob = encFile.readBytes()
                val p12Bytes = keyWrapper.unwrap(blob)
                loadIdentityFromPkcs12Bytes(p12Bytes)
            } catch (e: IdentityStorageException) {
                throw e
            } catch (e: Exception) {
                throw IdentityStorageException.Corrupted("Encrypted TLS identity keystore is corrupted: ${e.message}", e)
            }
            if (hasLegacy) {
                val msg = "Encrypted identity loaded, but legacy plaintext ${keyStoreFile.name} still exists on disk."
                logErrorSafe(msg)
                onLegacyMigrationWarning?.invoke(msg)
            }
            return identity
        }

        if (hasLegacy) {
            if (!keyStoreFile.canRead()) {
                throw IdentityStorageException.Inaccessible(
                    "TLS identity keystore is not readable: ${keyStoreFile.name}"
                )
            }
            val rawBytes = try {
                keyStoreFile.readBytes()
            } catch (e: Exception) {
                throw IdentityStorageException.Inaccessible("Failed to read ${keyStoreFile.name}: ${e.message}", e)
            }
            val identity = try {
                loadIdentityFromPkcs12Bytes(rawBytes)
            } catch (e: IdentityStorageException) {
                throw e
            } catch (e: Exception) {
                throw IdentityStorageException.Corrupted(
                    "TLS identity keystore is corrupted or invalid: ${e.message}",
                    e
                )
            }

            // Safe one-time migration to wrapped file; NEVER swallow failures silently on Android (F7).
            if (requireEncryption || keyWrapper.isAvailable()) {
                try {
                    if (!keyWrapper.isAvailable()) {
                        throw IllegalStateException("AndroidKeyStore provider is unavailable.")
                    }
                    val wrapped = keyWrapper.wrap(rawBytes)
                    writeFileAtomic0600(encFile, wrapped)
                    val roundTrip = keyWrapper.unwrap(encFile.readBytes())
                    val verified = loadIdentityFromPkcs12Bytes(roundTrip)
                    if (verified.fingerprintHex != identity.fingerprintHex) {
                        encFile.delete()
                        throw IllegalStateException("Migrated keystore fingerprint verification failed.")
                    }
                    if (!keyStoreFile.delete()) {
                        val msg = "Encrypted identity created, but legacy plaintext ${keyStoreFile.name} could not be deleted."
                        logErrorSafe(msg)
                        onLegacyMigrationWarning?.invoke(msg)
                    }
                } catch (e: Exception) {
                    val msg = "Legacy plaintext identity migration to AndroidKeyStore failed: ${e.message}"
                    logErrorSafe(msg, e)
                    onLegacyMigrationWarning?.invoke(msg)
                }
            }
            return identity
        }

        val (key, cert) = generateKeyAndCert(deviceId)
        val p12Bytes = encodePkcs12Bytes(key, cert)
        persistNewIdentityBytes(p12Bytes, keyStoreFile, encFile, requireEncryption, keyWrapper)
        return buildIdentityFromKeyAndCert(key, cert)
    }

    /**
     * Secara eksplisit membuat ulang identitas TLS hanya atas permintaan pemulihan pengguna.
     * File lama dicadangkan ke `.bak` sebelum identitas baru ditulis.
     * Fail-closed (F7): menolak menulis PKCS12 plaintext bila enkripsi wajib tetapi gagal.
     */
    fun resetAndRegenerateIdentity(
        deviceId: String,
        keyStoreFile: File,
        requireEncryption: Boolean = isRunningOnAndroidRuntime(),
        keyWrapper: IdentityKeyWrapper = AndroidKeyStoreWrapper
    ): TlsIdentity {
        val encFile = File(keyStoreFile.parentFile, "${keyStoreFile.name}.enc")
        val (key, cert) = generateKeyAndCert(deviceId)
        val p12Bytes = encodePkcs12Bytes(key, cert)

        // Wrap BEFORE moving old files to `.bak` so a Keystore failure never destroys existing files.
        val mustWrap = requireEncryption || keyWrapper !== AndroidKeyStoreWrapper || keyWrapper.isAvailable()
        val wrappedBytes = if (mustWrap) {
            if (!keyWrapper.isAvailable()) {
                val msg = "AndroidKeyStore is unavailable; refusing to persist unencrypted TLS private key."
                logErrorSafe(msg)
                throw IdentityStorageException.KeystoreUnavailable(msg)
            }
            try {
                keyWrapper.wrap(p12Bytes)
            } catch (e: Exception) {
                val msg = "Failed to wrap TLS identity with AndroidKeyStore: ${e.message}"
                logErrorSafe(msg, e)
                throw IdentityStorageException.KeystoreUnavailable(msg, e)
            }
        } else {
            null
        }

        if (encFile.exists()) {
            val bak = File(encFile.parentFile, "${encFile.name}.bak")
            if (!encFile.renameTo(bak)) {
                logErrorSafe("Failed to archive old encrypted identity to ${bak.name}")
            }
        }
        if (keyStoreFile.exists()) {
            val bak = File(keyStoreFile.parentFile, "${keyStoreFile.name}.bak")
            if (!keyStoreFile.renameTo(bak)) {
                logErrorSafe("Failed to archive old legacy identity to ${bak.name}")
            }
        }

        if (wrappedBytes != null) {
            writeFileAtomic0600(encFile, wrappedBytes)
        } else {
            writeFileAtomic0600(keyStoreFile, p12Bytes)
        }
        return buildIdentityFromKeyAndCert(key, cert)
    }

    /** Returns true if both encrypted `.enc` and legacy plaintext `.p12` files coexist on disk (R4). */
    fun hasLegacyPlaintextCoexisting(keyStoreFile: File): Boolean {
        val encFile = File(keyStoreFile.parentFile, "${keyStoreFile.name}.enc")
        return encFile.exists() && keyStoreFile.exists()
    }

    /**
     * Safely removes the legacy plaintext `.p12` file ONLY AFTER verifying that the encrypted
     * `.enc` file exists, unwraps cleanly through `keyWrapper`, and parses into a valid TLS identity (R4).
     * Throws `IdentityStorageException` without deleting `.p12` if `.enc` cannot be verified.
     */
    fun deleteLegacyPlaintextAfterVerifyingEncrypted(
        keyStoreFile: File,
        keyWrapper: IdentityKeyWrapper = AndroidKeyStoreWrapper
    ): Boolean {
        val encFile = File(keyStoreFile.parentFile, "${keyStoreFile.name}.enc")
        if (!encFile.exists() || !encFile.canRead()) {
            throw IdentityStorageException.Inaccessible(
                "Encrypted TLS identity ${encFile.name} is missing or unreadable; refusing to delete legacy plaintext."
            )
        }
        try {
            val blob = encFile.readBytes()
            val p12Bytes = keyWrapper.unwrap(blob)
            loadIdentityFromPkcs12Bytes(p12Bytes)
        } catch (e: IdentityStorageException) {
            throw e
        } catch (e: Exception) {
            throw IdentityStorageException.Corrupted(
                "Encrypted TLS identity verification failed; legacy plaintext preserved: ${e.message}",
                e
            )
        }
        if (!keyStoreFile.exists()) return true
        return keyStoreFile.delete()
    }

    private fun persistNewIdentityBytes(
        p12Bytes: ByteArray,
        keyStoreFile: File,
        encFile: File,
        requireEncryption: Boolean,
        keyWrapper: IdentityKeyWrapper
    ) {
        val mustWrap = requireEncryption || keyWrapper !== AndroidKeyStoreWrapper || keyWrapper.isAvailable()
        if (mustWrap) {
            if (!keyWrapper.isAvailable()) {
                val msg = "AndroidKeyStore is unavailable; refusing to write plaintext TLS identity."
                logErrorSafe(msg)
                throw IdentityStorageException.KeystoreUnavailable(msg)
            }
            val wrapped = try {
                keyWrapper.wrap(p12Bytes)
            } catch (e: Exception) {
                val msg = "Failed to wrap TLS identity with AndroidKeyStore: ${e.message}"
                logErrorSafe(msg, e)
                throw IdentityStorageException.KeystoreUnavailable(msg, e)
            }
            writeFileAtomic0600(encFile, wrapped)
            return
        }
        // Only reachable in host JVM unit tests (Build.VERSION.SDK_INT == 0) with default wrapper.
        writeFileAtomic0600(keyStoreFile, p12Bytes)
    }

    private fun loadIdentityFromPkcs12Bytes(p12Bytes: ByteArray): TlsIdentity {
        val ks = KeyStore.getInstance("PKCS12")
        val password = CharArray(0)
        ByteArrayInputStream(p12Bytes).use { ks.load(it, password) }
        val key = ks.getKey(KEYSTORE_ALIAS, password) as? PrivateKey
        val cert = ks.getCertificate(KEYSTORE_ALIAS) as? X509Certificate
        if (key == null || cert == null) {
            throw IdentityStorageException.Corrupted("TLS identity keystore is missing key or certificate entry.")
        }
        return buildIdentityFromKeyAndCert(key, cert)
    }

    private fun encodePkcs12Bytes(key: PrivateKey, cert: X509Certificate): ByteArray {
        val ks = KeyStore.getInstance("PKCS12")
        val password = CharArray(0)
        ks.load(null, password)
        ks.setKeyEntry(KEYSTORE_ALIAS, key, password, arrayOf(cert))
        val out = ByteArrayOutputStream()
        ks.store(out, password)
        return out.toByteArray()
    }

    private fun writeFileAtomic0600(target: File, bytes: ByteArray) {
        try {
            target.parentFile?.mkdirs()
            val tmpFile = File(target.parentFile, "${target.name}.tmp")
            FileOutputStream(tmpFile).use { it.write(bytes) }
            tmpFile.setReadable(false, false)
            tmpFile.setReadable(true, true)
            tmpFile.setWritable(false, false)
            tmpFile.setWritable(true, true)
            if (!tmpFile.renameTo(target)) {
                tmpFile.copyTo(target, overwrite = true)
                tmpFile.delete()
            }
        } catch (e: Exception) {
            throw IdentityStorageException.Inaccessible("Failed to persist ${target.name}: ${e.message}", e)
        }
    }

    private fun isAndroidKeyStoreAvailable(): Boolean = runCatching {
        KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).load(null)
        true
    }.getOrDefault(false)

    private fun getOrCreateWrapKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(WRAP_KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            WRAP_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun wrapWithAndroidKeyStore(plaintext: ByteArray): ByteArray {
        val key = getOrCreateWrapKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)
        val magic = ENCRYPTED_MAGIC.toByteArray(Charsets.US_ASCII)
        val out = ByteArray(magic.size + 1 + iv.size + ciphertext.size)
        System.arraycopy(magic, 0, out, 0, magic.size)
        out[magic.size] = iv.size.toByte()
        System.arraycopy(iv, 0, out, magic.size + 1, iv.size)
        System.arraycopy(ciphertext, 0, out, magic.size + 1 + iv.size, ciphertext.size)
        return out
    }

    private fun unwrapWithAndroidKeyStore(blob: ByteArray): ByteArray {
        val magic = ENCRYPTED_MAGIC.toByteArray(Charsets.US_ASCII)
        if (blob.size < magic.size + 1 + GCM_IV_LEN + 16) {
            throw IdentityStorageException.Corrupted("Encrypted keystore blob truncated.")
        }
        for (i in magic.indices) {
            if (blob[i] != magic[i]) {
                throw IdentityStorageException.Corrupted("Invalid encrypted keystore magic header.")
            }
        }
        val ivLen = blob[magic.size].toInt() and 0xFF
        val ivStart = magic.size + 1
        val ctStart = ivStart + ivLen
        if (ivLen != GCM_IV_LEN || ctStart >= blob.size) {
            throw IdentityStorageException.Corrupted("Invalid GCM IV length.")
        }
        val iv = blob.copyOfRange(ivStart, ctStart)
        val ciphertext = blob.copyOfRange(ctStart, blob.size)
        val key = getOrCreateWrapKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    /**
     * Menghasilkan identitas TLS 1.3 (ECDSA P-256 + X.509v3 self-signed certificate, masa berlaku 5 tahun).
     */
    fun generateIdentity(deviceId: String): TlsIdentity {
        val (key, cert) = generateKeyAndCert(deviceId)
        return buildIdentityFromKeyAndCert(key, cert)
    }

    /** Menghasilkan identitas dengan jendela `notBeforeMs..=notAfterMs` eksplisit (untuk uji validasi tanggal). */
    fun generateIdentityWithValidity(deviceId: String, notBeforeMs: Long, notAfterMs: Long): TlsIdentity {
        val (key, cert) = generateKeyAndCert(deviceId, notBeforeMs, notAfterMs)
        return buildIdentityFromKeyAndCert(key, cert)
    }

    private fun generateKeyAndCert(
        deviceId: String,
        notBeforeMs: Long = System.currentTimeMillis() - 24L * 60L * 60L * 1000L,
        notAfterMs: Long = System.currentTimeMillis() + DEFAULT_CERT_VALIDITY_MS
    ): Pair<PrivateKey, X509Certificate> {
        val keyPairGenerator = KeyPairGenerator.getInstance("EC")
        keyPairGenerator.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val keyPair = keyPairGenerator.generateKeyPair()

        val cleanDeviceHost = deviceId
            .lowercase(Locale.US)
            .filter { it in 'a'..'z' || it in '0'..'9' || it == '-' }
            .take(32)
            .ifEmpty { "android" }

        val sanDnsNames = listOf(
            FERRASH_SNI_HOST,
            "localhost",
            "$cleanDeviceHost.$FERRASH_SNI_HOST"
        )

        val certDer = DerX509Builder.buildSelfSignedEcCert(
            subjectPublicKeyInfoDer = keyPair.public.encoded,
            signFn = { tbsBytes ->
                val sig = Signature.getInstance("SHA256withECDSA")
                sig.initSign(keyPair.private)
                sig.update(tbsBytes)
                sig.sign()
            },
            commonName = FERRASH_SNI_HOST,
            sanDnsNames = sanDnsNames,
            notBeforeMs = notBeforeMs,
            notAfterMs = notAfterMs
        )

        val certFactory = CertificateFactory.getInstance("X.509")
        val certificate = certFactory.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
        return keyPair.private to certificate
    }

    private fun buildIdentityFromKeyAndCert(
        privateKey: PrivateKey,
        certificate: X509Certificate
    ): TlsIdentity {
        val fingerprintHex = computeCertFingerprint(certificate.encoded)
        val shortCode = ProtocolConstants.formatShortFingerprint(fingerprintHex)

        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType())
        keyStore.load(null, null)
        val password = CharArray(0)
        keyStore.setKeyEntry(KEYSTORE_ALIAS, privateKey, password, arrayOf(certificate))

        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(keyStore, password)
        val keyManagers = kmf.keyManagers

        val sslContext = SSLContext.getInstance(TLS_PROTOCOL)
        sslContext.init(keyManagers, arrayOf<TrustManager>(FerrashOptionalClientTrustManager()), SecureRandom())
        // Minimize TLS server session caching (JSSE/Conscrypt does not offer a standard disable-tickets flag,
        // so we pair minimal timeout with per-connection session invalidation — F17).
        runCatching {
            sslContext.serverSessionContext?.sessionCacheSize = 1
            sslContext.serverSessionContext?.sessionTimeout = 1
        }

        return TlsIdentity(
            serverSocketFactory = sslContext.serverSocketFactory,
            keyManagers = keyManagers,
            fingerprintHex = fingerprintHex,
            shortCode = shortCode,
            certificate = certificate
        )
    }

    /** Menghitung SHA-256 fingerprint (64 karakter hex uppercase) dari byte DER sertifikat X.509. */
    fun computeCertFingerprint(certDer: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(certDer)
        val out = StringBuilder(digest.size * 2)
        for (byte in digest) {
            out.append(String.format(Locale.US, "%02X", byte))
        }
        return out.toString()
    }

    /** Mengekstrak SHA-256 fingerprint sertifikat klien yang diverifikasi TLS pada sesi server. */
    fun extractAuthenticatedPeerFingerprint(socket: SSLSocket): String? {
        return runCatching {
            val leaf = socket.session.peerCertificates?.firstOrNull() as? X509Certificate
            leaf?.let { computeCertFingerprint(it.encoded) }
        }.getOrNull()
    }

    /**
     * Membuat SSLServerSocket dual-stack (IPv6+IPv4 wildcard, fallback 0.0.0.0) dengan TLSv1.3 wajib,
     * optional mTLS, dan ALPN `["ferrash/2", "ferrash/1"]` (tetap menerima klien v1 tanpa ALPN).
     */
    fun createServerSocket(identity: TlsIdentity, port: Int): SSLServerSocket {
        val server = identity.serverSocketFactory.createServerSocket() as SSLServerSocket
        server.reuseAddress = true
        server.enabledProtocols = arrayOf(TLS_PROTOCOL)
        server.needClientAuth = false
        server.wantClientAuth = true
        val params = server.sslParameters
        params.applicationProtocols = arrayOf(ProtocolV2Constants.ALPN_V2, ProtocolV2Constants.ALPN_V1)
        server.sslParameters = params
        // Wildcard InetSocketAddress(port) binds dual-stack IPv6+IPv4 on modern Android/JVM when IPv6 is enabled.
        try {
            server.bind(InetSocketAddress(port))
        } catch (_: Exception) {
            server.bind(InetSocketAddress("0.0.0.0", port))
        }
        return server
    }

    /** Configures ALPN negotiation on an accepted server-side SSLSocket prior to handshake. */
    fun configureServerSocketAlpn(socket: SSLSocket) {
        val params = socket.sslParameters
        params.applicationProtocols = arrayOf(ProtocolV2Constants.ALPN_V2, ProtocolV2Constants.ALPN_V1)
        socket.sslParameters = params
    }

    /**
     * Membuka koneksi TCP + TLS 1.3 penuh (tanpa session resumption) dengan ALPN opsional,
     * SNI `ferrash.local`, mTLS client cert, validasi tanggal sertifikat, & fingerprint pinning.
     */
    fun connectTls(
        host: String,
        port: Int,
        connectTimeoutMs: Int,
        handshakeTimeoutMs: Int,
        expectedFingerprint: String?,
        clientIdentity: TlsIdentity? = null,
        alpnProtocols: Array<String> = emptyArray()
    ): TlsClientConnection {
        val rawSocket = Socket()
        try {
            rawSocket.connect(InetSocketAddress(host, port), connectTimeoutMs)
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = handshakeTimeoutMs
            return upgradeSocketToTls(
                rawSocket = rawSocket,
                port = port,
                expectedFingerprint = expectedFingerprint,
                clientIdentity = clientIdentity,
                alpnProtocols = alpnProtocols
            )
        } catch (e: Exception) {
            runCatching { rawSocket.close() }
            throw e
        }
    }

    /**
     * Upgrades an ALREADY connected TCP socket to TLS 1.3 with optional client certificate auth
     * and TOFU fingerprint pinning. Separating this from `rawSocket.connect()` guarantees TLS
     * handshake errors are never misclassified as TCP failures.
     */
    fun upgradeSocketToTls(
        rawSocket: Socket,
        port: Int,
        expectedFingerprint: String?,
        clientIdentity: TlsIdentity? = null,
        alpnProtocols: Array<String> = emptyArray()
    ): TlsClientConnection {
        val capturedFingerprint = AtomicReference<String?>(null)
        val trustManager = FerrashTofuTrustManager(
            expectedFingerprint = expectedFingerprint,
            capturedFingerprint = capturedFingerprint
        )

        // Fresh SSLContext per connection + session invalidation ensures full authenticated TLS 1.3 handshake (no PSK reuse).
        val sslContext = SSLContext.getInstance(TLS_PROTOCOL)
        sslContext.init(clientIdentity?.keyManagers, arrayOf<TrustManager>(trustManager), SecureRandom())
        runCatching {
            sslContext.clientSessionContext?.sessionCacheSize = 1
            sslContext.clientSessionContext?.sessionTimeout = 1
        }

        val sslSocket = sslContext.socketFactory.createSocket(
            rawSocket,
            FERRASH_SNI_HOST,
            port,
            true
        ) as SSLSocket

        sslSocket.enabledProtocols = arrayOf(TLS_PROTOCOL)
        val params = sslSocket.sslParameters
        params.serverNames = listOf(SNIHostName(FERRASH_SNI_HOST))
        params.endpointIdentificationAlgorithm = null
        if (alpnProtocols.isNotEmpty()) {
            params.applicationProtocols = alpnProtocols
        }
        sslSocket.sslParameters = params

        sslSocket.startHandshake()
        runCatching { sslSocket.session.invalidate() }
        val selectedAlpn = runCatching { sslSocket.applicationProtocol.orEmpty() }.getOrDefault("")
        return TlsClientConnection(
            socket = sslSocket,
            peerFingerprintHex = capturedFingerprint.get(),
            negotiatedAlpn = selectedAlpn
        )
    }

    /** Attempts a bounded graceful TLS close (`close_notify`) without hanging indefinitely. */
    fun closeGracefully(socket: SSLSocket, timeoutMs: Int = 1_000) {
        runCatching {
            socket.soTimeout = timeoutMs
            socket.outputStream.flush()
        }
        runCatching { socket.close() }
    }
}

/**
 * TrustManager kustom untuk jaringan LAN P2P Ferrash:
 * - Memastikan peer menyajikan sertifikat X.509 yang valid dan tidak kosong.
 * - Menghitung SHA-256 DER fingerprint peer.
 * - Jika `expectedFingerprint` diberikan dan tidak cocok, menolak koneksi (anti-MITM).
 */
private class FerrashTofuTrustManager(
    private val expectedFingerprint: String?,
    private val capturedFingerprint: AtomicReference<String?>
) : X509TrustManager {

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        // Tidak digunakan (one-way TLS seperti Ferrash Windows).
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        val leaf = chain?.firstOrNull()
            ?: throw CertificateException("Peer did not present a TLS certificate.")

        try {
            leaf.checkValidity()
        } catch (e: CertificateExpiredException) {
            throw CertificateException("CERT_EXPIRED_OR_NOT_YET_VALID: Peer certificate has expired.", e)
        } catch (e: CertificateNotYetValidException) {
            throw CertificateException("CERT_EXPIRED_OR_NOT_YET_VALID: Peer certificate is not yet valid.", e)
        }

        val actualFp = FerrashTls.computeCertFingerprint(leaf.encoded)
        if (!expectedFingerprint.isNullOrBlank() && !expectedFingerprint.equals(actualFp, ignoreCase = true)) {
            throw CertificateException(
                "TLS certificate fingerprint mismatch (possible MITM): expected " +
                    "${ProtocolConstants.formatShortFingerprint(expectedFingerprint)}, got " +
                    ProtocolConstants.formatShortFingerprint(actualFp)
            )
        }
        capturedFingerprint.set(actualFp)
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

/**
 * TrustManager server untuk optional mutual TLS pada jaringan LAN P2P Ferrash:
 * menerima sertifikat self-signed klien setelah tanda tangan TLS 1.3 diverifikasi oleh engine JSSE,
 * lalu pemeriksaan kepercayaan (Trusted Devices) dilakukan pada fingerprint SHA-256 sertifikat.
 */
private class FerrashOptionalClientTrustManager : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        val leaf = chain?.firstOrNull()
            ?: throw CertificateException("Empty client TLS certificate chain.")
        if (leaf.encoded.isEmpty()) {
            throw CertificateException("Client certificate DER is empty.")
        }
        try {
            leaf.checkValidity()
        } catch (e: CertificateExpiredException) {
            throw CertificateException("CERT_EXPIRED_OR_NOT_YET_VALID: Client certificate has expired.", e)
        } catch (e: CertificateNotYetValidException) {
            throw CertificateException("CERT_EXPIRED_OR_NOT_YET_VALID: Client certificate is not yet valid.", e)
        }
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        // Server side only
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

/**
 * Encoder ASN.1 DER minimal untuk menghasilkan sertifikat X.509v3 self-signed ECDSA-SHA256
 * dengan SAN (Subject Alternative Name) sesuai standar RFC 5280 dan kompatibel dengan `rustls`.
 */
internal object DerX509Builder {
    // OID ecdsa-with-SHA256: 1.2.840.10045.4.3.2
    private val OID_ECDSA_SHA256 = byteArrayOf(
        0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02
    )
    // OID commonName: 2.5.4.3
    private val OID_COMMON_NAME = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)
    // OID basicConstraints: 2.5.29.19
    private val OID_BASIC_CONSTRAINTS = byteArrayOf(0x06, 0x03, 0x55, 0x1D, 0x13)
    // OID keyUsage: 2.5.29.15
    private val OID_KEY_USAGE = byteArrayOf(0x06, 0x03, 0x55, 0x1D, 0x0F)
    // OID subjectAltName: 2.5.29.17
    private val OID_SUBJECT_ALT_NAME = byteArrayOf(0x06, 0x03, 0x55, 0x1D, 0x11)

    fun buildSelfSignedEcCert(
        subjectPublicKeyInfoDer: ByteArray,
        signFn: (ByteArray) -> ByteArray,
        commonName: String,
        sanDnsNames: List<String>,
        notBeforeMs: Long = System.currentTimeMillis() - 24L * 60L * 60L * 1000L,
        notAfterMs: Long = System.currentTimeMillis() + 5L * 365L * 24L * 60L * 60L * 1000L
    ): ByteArray {
        val notBefore = Date(notBeforeMs)
        val notAfter = Date(notAfterMs)

        val serialBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val serial = BigInteger(1, serialBytes)

        val sigAlg = derSequence(OID_ECDSA_SHA256)
        val dn = buildCommonNameDn(commonName)
        val validity = derSequence(encodeTime(notBefore), encodeTime(notAfter))
        val extensions = buildExtensions(sanDnsNames)

        val tbs = derSequence(
            // [0] EXPLICIT version = v3 (2)
            derTag(0xA0, derInteger(BigInteger.valueOf(2))),
            derInteger(serial),
            sigAlg,
            dn,
            validity,
            dn,
            subjectPublicKeyInfoDer,
            // [3] EXPLICIT extensions
            derTag(0xA3, extensions)
        )

        val signatureDer = signFn(tbs)
        return derSequence(
            tbs,
            sigAlg,
            derBitString(signatureDer)
        )
    }

    private fun buildCommonNameDn(cn: String): ByteArray {
        val cnUtf8 = derTag(0x0C, cn.toByteArray(Charsets.UTF_8))
        val atv = derSequence(OID_COMMON_NAME, cnUtf8)
        val rdn = derTag(0x31, atv)
        return derSequence(rdn)
    }

    private fun buildExtensions(sanDnsNames: List<String>): ByteArray {
        // BasicConstraints: SEQUENCE {} (CA=false)
        val basicConstraints = derSequence(
            OID_BASIC_CONSTRAINTS,
            derBoolean(true),
            derOctetString(derSequence())
        )

        // KeyUsage: digitalSignature (bit 0 -> 0x80, 7 unused bits)
        val keyUsageBits = byteArrayOf(0x03, 0x02, 0x07, 0x80.toByte())
        val keyUsage = derSequence(
            OID_KEY_USAGE,
            derBoolean(true),
            derOctetString(keyUsageBits)
        )

        // SubjectAltName: SEQUENCE OF [2] IMPLICIT IA5String (dNSName)
        val dnsEntries = sanDnsNames.map { dns ->
            derTag(0x82, dns.toByteArray(Charsets.US_ASCII))
        }
        val sanValue = derSequence(*dnsEntries.toTypedArray())
        val sanExt = derSequence(
            OID_SUBJECT_ALT_NAME,
            derOctetString(sanValue)
        )

        return derSequence(basicConstraints, keyUsage, sanExt)
    }

    private fun encodeTime(date: Date): ByteArray {
        val utc = TimeZone.getTimeZone("UTC")
        val yearFormat = SimpleDateFormat("yyyy", Locale.US).apply { timeZone = utc }
        val year = yearFormat.format(date).toInt()
        return if (year in 1950..2049) {
            val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply { timeZone = utc }
            derTag(0x17, fmt.format(date).toByteArray(Charsets.US_ASCII))
        } else {
            val fmt = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US).apply { timeZone = utc }
            derTag(0x18, fmt.format(date).toByteArray(Charsets.US_ASCII))
        }
    }

    private fun derBoolean(value: Boolean): ByteArray =
        byteArrayOf(0x01, 0x01, if (value) 0xFF.toByte() else 0x00)

    private fun derInteger(value: BigInteger): ByteArray = derTag(0x02, value.toByteArray())

    private fun derBitString(bytes: ByteArray): ByteArray {
        val content = ByteArray(bytes.size + 1)
        content[0] = 0x00 // 0 unused bits
        System.arraycopy(bytes, 0, content, 1, bytes.size)
        return derTag(0x03, content)
    }

    private fun derOctetString(bytes: ByteArray): ByteArray = derTag(0x04, bytes)

    private fun derSequence(vararg items: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        for (item in items) body.write(item)
        return derTag(0x30, body.toByteArray())
    }

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(content.size + 6)
        out.write(tag)
        writeLength(out, content.size)
        out.write(content)
        return out.toByteArray()
    }

    private fun writeLength(out: ByteArrayOutputStream, length: Int) {
        when {
            length < 0x80 -> out.write(length)
            length < 0x100 -> {
                out.write(0x81)
                out.write(length)
            }
            length < 0x10000 -> {
                out.write(0x82)
                out.write((length ushr 8) and 0xFF)
                out.write(length and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((length ushr 16) and 0xFF)
                out.write((length ushr 8) and 0xFF)
                out.write(length and 0xFF)
            }
        }
    }
}
