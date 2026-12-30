package com.ferrash.app

import com.ferrash.app.data.FerrashPreferences
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.settings.AppLanguage
import com.ferrash.app.settings.AppSettings
import com.ferrash.app.settings.TrustedDevice
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.IncomingApproval
import com.ferrash.app.transfer.SendTransferRequest
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.TransferFileSource
import com.ferrash.app.transfer.TransferSender
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Pengujian Stage 4D Android:
 * - Default aman Auto Accept OFF & Bahasa Indonesia default
 * - Persistensi Trusted Devices JSON + validasi fingerprint
 * - Identitas TLS persisten PKCS12 lintas restart
 * - Optional mutual TLS untuk Auto Accept (terpercaya vs spoofing vs unauthenticated)
 * - Paritas kunci string resources Bahasa Indonesia & English serta bebas jargon teknis
 */
class Stage4DTests {

    @Test
    fun defaults_autoAcceptOff_and_indonesianDefault() {
        val defaults = AppSettings()
        assertFalse("Auto Accept harus OFF secara default", defaults.autoAcceptEnabled)
        assertEquals(AppLanguage.INDONESIAN, defaults.language)
    }

    @Test
    fun trustedDevices_jsonPersistenceRoundTrip_andSecurityValidation() {
        val validFp = "0123456789ABCDEF".repeat(4)
        val attackerFp = "FEDCBA9876543210".repeat(4)
        val trusted = TrustedDevice(
            deviceId = "win-laptop-1",
            deviceName = "Laptop-Kerja",
            deviceType = DeviceType.WINDOWS,
            certFingerprint = validFp
        )
        val invalid = TrustedDevice(
            deviceId = "bad-id",
            deviceName = "Bad",
            deviceType = DeviceType.OTHER,
            certFingerprint = "too-short"
        )

        val encoded = FerrashPreferences.encodeTrustedDevices(listOf(trusted, invalid))
        val decoded = FerrashPreferences.decodeTrustedDevices(encoded)

        assertEquals(1, decoded.size)
        val reloaded = decoded.first()
        assertEquals("win-laptop-1", reloaded.deviceId)
        assertEquals("Laptop-Kerja", reloaded.deviceName)
        assertEquals(DeviceType.WINDOWS, reloaded.deviceType)

        assertTrue(reloaded.matchesAuthenticated("win-laptop-1", validFp.lowercase()))
        assertFalse(reloaded.matchesAuthenticated("win-laptop-1", null))
        assertFalse(reloaded.matchesAuthenticated("win-laptop-1", attackerFp))
        assertFalse(reloaded.matchesAuthenticated("other-pc", validFp))
    }

    @Test
    fun persistentTlsIdentity_reusesSameFingerprintAcrossRestarts() {
        val tempDir = Files.createTempDirectory("ferrash-tls-p12").toFile()
        try {
            val ksFile = File(tempDir, "ferrash_identity.p12")
            val first = FerrashTls.loadOrGenerateIdentity("android-test-1", ksFile)
            assertTrue(ksFile.exists())
            val second = FerrashTls.loadOrGenerateIdentity("android-test-1", ksFile)

            assertEquals(first.fingerprintHex, second.fingerprintHex)
            assertEquals(first.shortCode, second.shortCode)
            assertEquals(64, first.fingerprintHex.length)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun optionalMtls_authenticatesTrustedSender_andBlocksSpoofedAutoAccept() = runBlocking {
        val tempDir = Files.createTempDirectory("ferrash-mtls-test").toFile()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val receiverTls = FerrashTls.generateIdentity("android-receiver")
            val trustedSenderTls = FerrashTls.generateIdentity("win-trusted")
            val attackerTls = FerrashTls.generateIdentity("win-attacker")

            val trustedList = listOf(
                TrustedDevice(
                    deviceId = "win-trusted",
                    deviceName = "Work-Laptop",
                    deviceType = DeviceType.WINDOWS,
                    certFingerprint = trustedSenderTls.fingerprintHex
                )
            )

            val storage = DirectoryTransferStorage(tempDir)
            val cancelReg = ConcurrentHashMap<String, TransferCancelHandle>()
            val startedPort = CompletableDeferred<Int>()
            val autoAcceptEnabled = AtomicBoolean(true)
            var lastAutoAccepted = false
            var terminalDeferred = CompletableDeferred<TransferEvent>()

            val server = FerrashTlsServer(
                scope = scope,
                identityProvider = {
                    LocalIdentity(
                        deviceId = "android-receiver",
                        deviceName = "HP-Receiver",
                        deviceType = DeviceType.ANDROID,
                        listenPort = if (startedPort.isCompleted) startedPort.getCompleted() else 0,
                        certFingerprint = receiverTls.fingerprintHex,
                        receiveReady = true
                    )
                },
                storageProvider = { storage },
                cancelRegistry = cancelReg,
                onConnectionEvent = { ev ->
                    if (ev is com.ferrash.app.network.ConnectionEvent.ListenerStarted) {
                        startedPort.complete(ev.port)
                    }
                },
                onTransferEvent = { ev ->
                    when (ev) {
                        is TransferEvent.IncomingOffer -> {
                            val req = ev.handle.request
                            val trusted = autoAcceptEnabled.get() && trustedList.any {
                                it.matchesAuthenticated(req.senderId, req.authenticatedFingerprint)
                            }
                            lastAutoAccepted = trusted
                            ev.handle.decision.complete(
                                IncomingApproval(
                                    accepted = trusted,
                                    conflictResolution = ConflictResolution.RENAME,
                                    reason = if (trusted) null else "Manual approval required"
                                )
                            )
                        }
                        is TransferEvent.Completed, is TransferEvent.Cancelled, is TransferEvent.Failed -> {
                            terminalDeferred.complete(ev)
                        }
                        else -> Unit
                    }
                }
            )

            server.start(receiverTls, 0)
            val port = withTimeout(5_000) { startedPort.await() }

            val payloadBytes = "Halo Stage 4D mTLS Auto Accept!".toByteArray()
            val fakeSource = object : TransferFileSource {
                override val name: String = "catatan.txt"
                override val sizeBytes: Long = payloadBytes.size.toLong()
                override fun openInputStream(): InputStream = ByteArrayInputStream(payloadBytes)
            }

            val senderIdentity = LocalIdentity(
                deviceId = "win-trusted",
                deviceName = "Work-Laptop",
                deviceType = DeviceType.WINDOWS,
                listenPort = 53318,
                certFingerprint = trustedSenderTls.fingerprintHex
            )

            // 1. Pengirim tepercaya dengan client cert TLS valid -> Auto Accept!
            terminalDeferred = CompletableDeferred()
            TransferSender.runSendTransfer(
                req = SendTransferRequest(
                    transferId = "tx-trusted-1",
                    targetHost = "127.0.0.1",
                    targetPort = port,
                    targetName = "HP-Receiver",
                    expectedFingerprint = receiverTls.fingerprintHex,
                    files = listOf(fakeSource),
                    local = senderIdentity,
                    clientIdentity = trustedSenderTls
                ),
                cancelHandle = TransferCancelHandle(),
                onEvent = {}
            )
            val res1 = withTimeout(5_000) { terminalDeferred.await() }
            assertTrue("Authenticated trusted sender MUST auto-accept", lastAutoAccepted)
            assertTrue(res1 is TransferEvent.Completed)

            // 2. Penyerang memalsukan senderId & JSON fingerprint tetapi memakai sertifikat berbeda -> Diblokir!
            terminalDeferred = CompletableDeferred()
            TransferSender.runSendTransfer(
                req = SendTransferRequest(
                    transferId = "tx-spoof-2",
                    targetHost = "127.0.0.1",
                    targetPort = port,
                    targetName = "HP-Receiver",
                    expectedFingerprint = receiverTls.fingerprintHex,
                    files = listOf(fakeSource),
                    local = senderIdentity,
                    clientIdentity = attackerTls
                ),
                cancelHandle = TransferCancelHandle(),
                onEvent = {}
            )
            val res2 = withTimeout(5_000) { terminalDeferred.await() }
            assertFalse("Spoofed sender with different TLS cert MUST NOT auto-accept", lastAutoAccepted)
            assertTrue(res2 is TransferEvent.Cancelled)

            // 3. Klien tanpa client cert TLS (unauthenticated) -> Diblokir!
            terminalDeferred = CompletableDeferred()
            TransferSender.runSendTransfer(
                req = SendTransferRequest(
                    transferId = "tx-unauth-3",
                    targetHost = "127.0.0.1",
                    targetPort = port,
                    targetName = "HP-Receiver",
                    expectedFingerprint = receiverTls.fingerprintHex,
                    files = listOf(fakeSource),
                    local = senderIdentity,
                    clientIdentity = null
                ),
                cancelHandle = TransferCancelHandle(),
                onEvent = {}
            )
            val res3 = withTimeout(5_000) { terminalDeferred.await() }
            assertFalse("Unauthenticated sender MUST NOT auto-accept", lastAutoAccepted)
            assertTrue(res3 is TransferEvent.Cancelled)

            // 4. Auto Accept OFF -> pengirim tepercaya sekalipun tidak diterima otomatis!
            autoAcceptEnabled.set(false)
            terminalDeferred = CompletableDeferred()
            TransferSender.runSendTransfer(
                req = SendTransferRequest(
                    transferId = "tx-off-4",
                    targetHost = "127.0.0.1",
                    targetPort = port,
                    targetName = "HP-Receiver",
                    expectedFingerprint = receiverTls.fingerprintHex,
                    files = listOf(fakeSource),
                    local = senderIdentity,
                    clientIdentity = trustedSenderTls
                ),
                cancelHandle = TransferCancelHandle(),
                onEvent = {}
            )
            withTimeout(5_000) { terminalDeferred.await() }
            assertFalse("Auto Accept OFF MUST NOT auto-accept", lastAutoAccepted)

            server.stop()
        } finally {
            scope.cancel()
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun stringResources_idAndEnHaveExactKeyParity_andNoTechnicalJargon() {
        val baseDir = File("src/main/res")
        val idStrings = parseStringsXml(File(baseDir, "values/strings.xml"))
        val inStrings = parseStringsXml(File(baseDir, "values-in/strings.xml"))
        val enStrings = parseStringsXml(File(baseDir, "values-en/strings.xml"))

        assertTrue("strings.xml should have rich localized entries", idStrings.size >= 100)
        assertEquals("values/strings.xml and values-in/strings.xml must match", idStrings.keys, inStrings.keys)
        assertEquals("values/strings.xml and values-en/strings.xml must have identical keys", idStrings.keys, enStrings.keys)

        val forbidden = listOf("tls", "tcp", "udp", "mdns", "nsd", "sha-256", "handshake", "socket", "saf ")
        for ((lang, map) in listOf("ID" to idStrings, "EN" to enStrings)) {
            for ((key, value) in map) {
                assertTrue("$lang/$key must not be empty", value.isNotBlank())
                val lower = value.lowercase()
                for (bad in forbidden) {
                    assertFalse(
                        "$lang/$key ('$value') leaked technical jargon '$bad'",
                        lower.contains(bad)
                    )
                }
            }
        }
    }

    private fun parseStringsXml(file: File): Map<String, String> {
        assertTrue("Missing resource file: ${file.absolutePath}", file.exists())
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
        val nodes = doc.getElementsByTagName("string")
        val map = LinkedHashMap<String, String>()
        for (i in 0 until nodes.length) {
            val node = nodes.item(i)
            val name = node.attributes.getNamedItem("name").nodeValue
            map[name] = node.textContent
        }
        return map
    }
}
