package com.ferrash.app

import androidx.documentfile.provider.DocumentFile
import com.ferrash.app.data.FerrashViewModel
import com.ferrash.app.discovery.MdnsDiscoveryManager
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.Device
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashProtocolV2
import com.ferrash.app.network.FerrashProtocolV2Exception
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FileEntryV2
import com.ferrash.app.network.IdentityKeyWrapper
import com.ferrash.app.network.IdentityStorageException
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.MsgTypeV2
import com.ferrash.app.network.PairingPayload
import com.ferrash.app.network.ProtocolMessage
import com.ferrash.app.network.ProtocolV2Constants
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.network.TransferFileMeta
import com.ferrash.app.network.V2FrameBody
import com.ferrash.app.transfer.AndroidTransferStorage
import com.ferrash.app.transfer.ConnectionLimits
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.IncomingApproval
import com.ferrash.app.transfer.IncomingOfferPayload
import com.ferrash.app.transfer.LocalFileSource
import com.ferrash.app.transfer.SendTransferRequest
import com.ferrash.app.transfer.TempPartHandle
import com.ferrash.app.transfer.TransferDestinationStorage
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.TransferReceiver
import com.ferrash.app.transfer.V2TransferEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.SSLSocket

/**
 * Round 2 Security & Reliability Regression Tests (R1, R4, R5, R6, R8, R9, R10, R11, R14).
 */
class SecurityRound2Test {

    private class XorTestKeyWrapper(private val available: Boolean = true, private val failUnwrap: Boolean = false) : IdentityKeyWrapper {
        override fun isAvailable(): Boolean = available
        override fun wrap(plaintext: ByteArray): ByteArray =
            ByteArray(plaintext.size) { i -> (plaintext[i].toInt() xor 0x5A).toByte() }
        override fun unwrap(blob: ByteArray): ByteArray {
            if (failUnwrap) throw IllegalStateException("simulated keystore decrypt failure")
            return ByteArray(blob.size) { i -> (blob[i].toInt() xor 0x5A).toByte() }
        }
    }

    @Test
    fun r1_externalDeepLinkRemovedFromManifestAndActivityAndInAppPairingStillWorks() {
        val manifestFile = listOf(
            File("src/main/AndroidManifest.xml"),
            File("app/src/main/AndroidManifest.xml")
        ).first { it.exists() }
        val manifestText = manifestFile.readText(Charsets.UTF_8)

        assertFalse(
            "AndroidManifest.xml must NOT declare a BROWSABLE intent-filter for external deep links",
            manifestText.contains("android.intent.category.BROWSABLE")
        )
        assertFalse(
            "AndroidManifest.xml must NOT declare an external ferrash:// scheme deep link",
            manifestText.contains("android:scheme=\"ferrash\"")
        )
        assertFalse(
            "TransferForegroundService must remain android:exported=\"false\"",
            manifestText.contains("TransferForegroundService") &&
                manifestText.substringAfter("TransferForegroundService").substringBefore("/>")
                    .contains("android:exported=\"true\"")
        )

        val mergedManifest = listOf(
            File("build/intermediates/merged_manifests/debug/processDebugMainManifest/AndroidManifest.xml"),
            File("app/build/intermediates/merged_manifests/debug/processDebugMainManifest/AndroidManifest.xml")
        ).firstOrNull { it.exists() }
        if (mergedManifest != null) {
            val mergedText = mergedManifest.readText(Charsets.UTF_8)
            assertFalse(
                "Merged manifest must NOT declare scheme ferrash",
                mergedText.contains("android:scheme=\"ferrash\"")
            )
            assertFalse(
                "Merged manifest must NOT contain BROWSABLE ferrash:// deep link",
                mergedText.contains("android.intent.category.BROWSABLE") &&
                    mergedText.contains("android:scheme=\"ferrash\"")
            )
        }

        val vmMethods = FerrashViewModel::class.java.declaredMethods.map { it.name }
        assertFalse(vmMethods.contains("handleIncomingPairingDeepLink"))
        val actMethods = MainActivity::class.java.declaredMethods.map { it.name }
        assertFalse(actMethods.contains("extractPairingUri"))

        val fp = "A".repeat(64)
        val uri = "ferrash://pair?v=1&id=win-peer-1&name=DesktopPC&type=windows&fp=$fp&port=53317&ip=192.168.1.20"
        val parsed = PairingPayload.parseUri(uri).getOrThrow()
        assertEquals("win-peer-1", parsed.deviceId)
        assertEquals(fp, parsed.certFingerprint)
        assertEquals(53317, parsed.port)
    }

    @Test
    fun r4_coexistingEncAndPlaintextDetectedAndOnlyDeletedAfterEncVerified() {
        val dir = Files.createTempDirectory("ferrash-r4-coexist").toFile()
        try {
            val p12 = File(dir, "ferrash_identity.p12")
            val enc = File(dir, "ferrash_identity.p12.enc")
            val wrapper = XorTestKeyWrapper(available = true)

            // 1. Create encrypted identity, then place a coexisting legacy plaintext .p12 next to it
            val initial = FerrashTls.loadOrGenerateIdentity("android-r4", p12, requireEncryption = true, keyWrapper = wrapper)
            assertTrue(enc.exists())
            assertFalse(p12.exists())
            p12.writeBytes(wrapper.unwrap(enc.readBytes()))
            assertTrue(FerrashTls.hasLegacyPlaintextCoexisting(p12))

            // 2. Loading while both coexist MUST emit a persistent warning!
            var warningFired: String? = null
            val reloaded = FerrashTls.loadOrGenerateIdentity(
                deviceId = "android-r4",
                keyStoreFile = p12,
                requireEncryption = true,
                keyWrapper = wrapper,
                onLegacyMigrationWarning = { warningFired = it }
            )
            assertEquals(initial.fingerprintHex, reloaded.fingerprintHex)
            assertNotNull("Coexisting .enc + .p12 must trigger warning", warningFired)

            // 3. If .enc fails verification, deleteLegacyPlaintextAfterVerifyingEncrypted MUST throw & KEEP .p12!
            try {
                FerrashTls.deleteLegacyPlaintextAfterVerifyingEncrypted(p12, keyWrapper = XorTestKeyWrapper(failUnwrap = true))
                fail("Expected IdentityStorageException when .enc verification fails")
            } catch (_: IdentityStorageException) {
                assertTrue("Legacy .p12 MUST NOT be deleted when .enc fails verification", p12.exists())
            }

            // 4. Once .enc verifies cleanly, deleteLegacyPlaintextAfterVerifyingEncrypted safely deletes .p12!
            assertTrue(FerrashTls.deleteLegacyPlaintextAfterVerifyingEncrypted(p12, keyWrapper = wrapper))
            assertFalse(p12.exists())
            assertTrue(enc.exists())
            assertFalse(FerrashTls.hasLegacyPlaintextCoexisting(p12))

            // 5. Verify SettingsScreen guards Reset Security Identity behind an explicit confirmation dialog (not 1-tap).
            val settingsSrc = listOf(
                File("src/main/java/com/ferrash/app/ui/screens/SettingsScreen.kt"),
                File("app/src/main/java/com/ferrash/app/ui/screens/SettingsScreen.kt")
            ).first { it.exists() }.readText(Charsets.UTF_8)
            assertTrue(settingsSrc.contains("showResetIdentityConfirmDialog"))
            assertTrue(settingsSrc.contains("dlg_reset_identity_title"))
            assertTrue(settingsSrc.contains("btn_delete_legacy_plaintext"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun r5_connectionLimitsReserveOnlyRemainingBytesForConcurrentTransfersAndResume() {
        // Fake storage with exactly 250 KiB + safety margin free
        val freeTotal = TransferDestinationStorage.STORAGE_SAFETY_MARGIN_BYTES + 250L * 1024L
        val fakeStorage = object : TransferDestinationStorage {
            override fun availableFreeBytes(): Long = freeTotal
            override fun findExistingConflicts(fileNames: List<String>): List<String> = emptyList()
            override fun createTempPart(): TempPartHandle = throw UnsupportedOperationException()
            override fun commitTempFile(tempPart: TempPartHandle, fileName: String, resolution: ConflictResolution, relativePath: String?): String = ""
        }

        val limits = ConnectionLimits(maxActiveTransfers = 2)
        // Concurrent transfer A reserves 150 KiB -> leaves 100 KiB available
        val guardA = limits.tryReserveDiskSpace(fakeStorage, 150L * 1024L)
        assertEquals(150L * 1024L, limits.currentReservedDiskBytes())

        // If resume tried to double-count full 200 KiB -> rejected!
        try {
            limits.tryReserveDiskSpace(fakeStorage, 200L * 1024L)
            fail("Full 200 KiB must be rejected alongside 150 KiB reservation")
        } catch (e: FerrashProtocolV2Exception) {
            assertEquals(FerrashErrorCode.INSUFFICIENT_STORAGE, e.errorCode)
        }

        // Reserving ONLY remaining 80 KiB (200 KiB - 120 KiB already written) -> SUCCEEDS!
        val guardResume = limits.tryReserveDiskSpace(fakeStorage, 80L * 1024L)
        assertEquals(230L * 1024L, limits.currentReservedDiskBytes())

        // Active transfer permits enforce cap = 2 cleanly
        val p1 = limits.tryAcquireActiveTransfer()
        val p2 = limits.tryAcquireActiveTransfer()
        assertNotNull(p1)
        assertNotNull(p2)
        assertNull("3rd concurrent active transfer/resume must be rejected", limits.tryAcquireActiveTransfer())

        p1!!.close()
        p2!!.close()
        guardResume.close()
        guardA.close()
        assertEquals(0L, limits.currentReservedDiskBytes())
    }

    @Test
    fun r6_v1SlowDripAbortedByWatchdogAndNormalV1TransferCompletes(): Unit = runBlocking {
        val dir = Files.createTempDirectory("ferrash-r6-v1").toFile()
        try {
            val storage = DirectoryTransferStorage(dir)
            val srvId = FerrashTls.generateIdentity("srv-r6")
            val serverSocket = FerrashTls.createServerSocket(srvId, 0)
            val port = serverSocket.localPort

            // 1. Slow-drip v1 sender (128 bytes every 130ms against 350ms / 16 KiB watchdog) -> MUST fail!
            val dripEvents = CopyOnWriteArrayList<TransferEvent>()
            val srvJob1 = launch(Dispatchers.IO) {
                val sock = serverSocket.accept() as SSLSocket
                sock.startHandshake()
                val input = DataInputStream(BufferedInputStream(sock.inputStream))
                val output = BufferedOutputStream(sock.outputStream)
                val offer = IncomingOfferPayload(
                    transferId = "tx-r6-drip",
                    senderId = "drip",
                    senderName = "Drip",
                    senderType = DeviceType.WINDOWS,
                    senderIp = "127.0.0.1",
                    senderFingerprint = null,
                    authenticatedFingerprint = null,
                    files = listOf(TransferFileMeta("drip.bin", 64L * 1024L, null))
                )
                TransferReceiver.handleIncomingTransfer(
                    socket = sock,
                    input = input,
                    output = output,
                    offer = offer,
                    receiveReady = true,
                    storage = storage,
                    cancelHandle = TransferCancelHandle(),
                    onEvent = { ev ->
                        dripEvents.add(ev)
                        if (ev is TransferEvent.IncomingOffer) {
                            ev.handle.decision.complete(IncomingApproval(true, ConflictResolution.RENAME))
                        }
                    },
                    progressWindowMs = 350L,
                    minProgressBytesPerWindow = 16L * 1024L
                )
                runCatching { sock.close() }
            }

            val cliConn1 = FerrashTls.connectTls("127.0.0.1", port, 3000, 3000, srvId.fingerprintHex)
            val cliIn1 = DataInputStream(BufferedInputStream(cliConn1.socket.inputStream))
            val cliOut1 = BufferedOutputStream(cliConn1.socket.outputStream)
            // Read TransferDecision
            FerrashProtocol.readWireFrame(cliIn1, ByteArray(1024))
            FerrashProtocol.writeJsonFrame(cliOut1, ProtocolMessage.FileStart("tx-r6-drip", 0, "drip.bin", 64L * 1024L))
            val tiny = ByteArray(128) { 0x11 }
            repeat(6) {
                delay(130)
                runCatching { FerrashProtocol.writeChunkFrame(cliOut1, tiny, tiny.size) }
            }
            srvJob1.join()
            runCatching { cliConn1.socket.close() }
            assertTrue(
                "Slow-drip v1 transfer must fail via watchdog, events=$dripEvents",
                dripEvents.any { it is TransferEvent.Failed && it.error.contains("stalled", ignoreCase = true) }
            )
            assertFalse(File(dir, "drip.bin").exists())

            // 2. Normal steady v1 transfer completes cleanly under identical watchdog!
            val okData = ByteArray(48 * 1024) { (it % 251).toByte() }
            val shaHex = MessageDigest.getInstance("SHA-256").digest(okData)
                .joinToString("") { String.format(Locale.US, "%02x", it) }
            val okEvents = CopyOnWriteArrayList<TransferEvent>()
            val srvJob2 = launch(Dispatchers.IO) {
                val sock = serverSocket.accept() as SSLSocket
                sock.startHandshake()
                val input = DataInputStream(BufferedInputStream(sock.inputStream))
                val output = BufferedOutputStream(sock.outputStream)
                val offer = IncomingOfferPayload(
                    transferId = "tx-r6-ok",
                    senderId = "ok",
                    senderName = "Steady",
                    senderType = DeviceType.WINDOWS,
                    senderIp = "127.0.0.1",
                    senderFingerprint = null,
                    authenticatedFingerprint = null,
                    files = listOf(TransferFileMeta("steady.bin", okData.size.toLong(), null))
                )
                TransferReceiver.handleIncomingTransfer(
                    socket = sock,
                    input = input,
                    output = output,
                    offer = offer,
                    receiveReady = true,
                    storage = storage,
                    cancelHandle = TransferCancelHandle(),
                    onEvent = { ev ->
                        okEvents.add(ev)
                        if (ev is TransferEvent.IncomingOffer) {
                            ev.handle.decision.complete(IncomingApproval(true, ConflictResolution.RENAME))
                        }
                    },
                    progressWindowMs = 350L,
                    minProgressBytesPerWindow = 16L * 1024L
                )
                runCatching { sock.close() }
            }

            val cliConn2 = FerrashTls.connectTls("127.0.0.1", port, 3000, 3000, srvId.fingerprintHex)
            val cliIn2 = DataInputStream(BufferedInputStream(cliConn2.socket.inputStream))
            val cliOut2 = BufferedOutputStream(cliConn2.socket.outputStream)
            FerrashProtocol.readWireFrame(cliIn2, ByteArray(1024))
            FerrashProtocol.writeJsonFrame(cliOut2, ProtocolMessage.FileStart("tx-r6-ok", 0, "steady.bin", okData.size.toLong()))
            FerrashProtocol.writeChunkFrame(cliOut2, okData, okData.size)
            FerrashProtocol.writeJsonFrame(cliOut2, ProtocolMessage.FileDone("tx-r6-ok", 0, shaHex))
            FerrashProtocol.readWireFrame(cliIn2, ByteArray(1024))
            FerrashProtocol.writeJsonFrame(cliOut2, ProtocolMessage.TransferComplete("tx-r6-ok"))
            srvJob2.join()
            runCatching { cliConn2.socket.close() }
            runCatching { serverSocket.close() }

            assertTrue("Normal v1 transfer must complete, events=$okEvents", okEvents.any { it is TransferEvent.Completed })
            assertTrue(File(dir, "steady.bin").readBytes().contentEquals(okData))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun r8_deepValidFolderOver240CharsAcceptedNonLatin1NfcCollidesAndSafEmptyDirsCleaned() {
        // 1. Deep legitimate folder (> 240 chars) whose Android absolute path fits PATH_MAX is ACCEPTED!
        val deepRel = listOf(
            "Arsip_Proyek_Kerja_Tahunan_2026_Divisi_Operasional",
            "Departemen_Keuangan_dan_Pengelolaan_Aset_Wilayah_Barat",
            "Dokumentasi_Audit_Internal_Triwulan_Keempat_Final",
            "Lampiran_Bukti_Transaksi_Resmi_Bulan_Desember",
            "Subfolder_Verifikasi_Berkas_Tambahan_2026",
            "Laporan_Keuangan_Final_2026.pdf"
        ).joinToString("/")
        assertTrue("Expected deepRel > 240 chars, got ${deepRel.length}", deepRel.length > 240)
        assertNull(
            "Deep legitimate folder fitting Android PATH_MAX must be accepted",
            ProtocolConstants.validateManifestPathsAndCollisions(listOf("Laporan_Keuangan_Final_2026.pdf" to deepRel))
        )

        // 2. Non-Latin-1 NFC vs NFD collisions rejected (Greek, Cyrillic, Vietnamese, Hangul)
        val pairs = listOf(
            "\u03AClpha.txt" to "\u03B1\u0301lpha.txt",
            "фа\u0439л.txt" to "фа\u0438\u0306л.txt",
            "vi\u1EC7t.pdf" to "vie\u0302\u0323t.pdf",
            "\uD55C글.txt" to "\u1112\u1161\u11AB글.txt"
        )
        for ((nfc, nfd) in pairs) {
            assertNotNull(
                "Non-Latin-1 NFC/NFD collision ($nfc vs $nfd) must be rejected",
                ProtocolConstants.validateManifestPathsAndCollisions(listOf(nfc to null, nfd to null))
            )
        }

        // 3. Legitimate Indonesian & Unicode battery accepted
        for (good in listOf(
            "Laporan Keuangan (Final) 2026.pdf",
            "Foto Liburan - Bali & Yogyakarta!.jpg",
            "Tiếng Việt có dấu.pdf",
            "한국어_문서.txt"
        )) {
            assertTrue("Expected legitimate name '$good' to be accepted", ProtocolConstants.isSafeFileName(good))
        }

        // 4. Android SAF empty created directory cleanup helper removes newly created empty dirs (R8b)
        val root = Files.createTempDirectory("ferrash-r8-saf").toFile()
        try {
            val d1 = File(root, "new_alpha").apply { mkdir() }
            val d2 = File(d1, "new_beta").apply { mkdir() }
            val d3 = File(d2, "new_gamma").apply { mkdir() }
            AndroidTransferStorage.cleanupEmptySafDirectories(
                listOf(DocumentFile.fromFile(d1), DocumentFile.fromFile(d2), DocumentFile.fromFile(d3))
            )
            assertFalse("Empty newly created SAF dir tree must be cleaned up", d1.exists())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun r9_localDeviceNameValidationRejectsBidiZwspControlAndBilingualStringsExist() {
        for (bad in listOf("Phone\u202Eexe", "Dev\u200BName", "\uFEFFPixel", "Bad\nName", "Null\u0000Byte")) {
            try {
                FerrashProtocol.sanitizeDeviceName(bad)
                fail("Expected unsafe local device name '$bad' to be rejected")
            } catch (_: Exception) {
                // Expected
            }
        }
        assertEquals("Samsung Galaxy S24", FerrashProtocol.sanitizeDeviceName("  Samsung Galaxy S24  "))

        for (rel in listOf("values/strings.xml", "values-in/strings.xml", "values-en/strings.xml")) {
            val xml = listOf(File("src/main/res/$rel"), File("app/src/main/res/$rel")).first { it.exists() }.readText()
            assertTrue("$rel must define err_name_invalid_chars", xml.contains("err_name_invalid_chars"))
            assertTrue("$rel must define dlg_reset_identity_title", xml.contains("dlg_reset_identity_title"))
            assertTrue("$rel must define warn_identity_plaintext_coexist", xml.contains("warn_identity_plaintext_coexist"))
        }
    }

    @Test
    fun r10_clientRejectsSessionAckInReplyToMismatchAndNonMonotonicServerMsgId(): Unit = runBlocking {
        val dir = Files.createTempDirectory("ferrash-r10-kt").toFile()
        try {
            val sample = File(dir, "tiny.txt").apply { writeText("hello r10 android") }
            val srvId = FerrashTls.generateIdentity("mock-srv-r10")
            val cliId = FerrashTls.generateIdentity("mock-cli-r10")
            val local = LocalIdentity("mock-cli-r10", "CliR10", DeviceType.ANDROID, 53317, cliId.fingerprintHex, true)

            suspend fun runMock(badReplyTo: Boolean, nonMonotonicDecision: Boolean): com.ferrash.app.transfer.V2SendOutcome {
                val ss = FerrashTls.createServerSocket(srvId, 0)
                val port = ss.localPort
                val srvJob = launch(Dispatchers.IO) {
                    val sock = ss.accept() as SSLSocket
                    FerrashTls.configureServerSocketAlpn(sock)
                    sock.startHandshake()
                    val inp = DataInputStream(BufferedInputStream(sock.inputStream))
                    val out = BufferedOutputStream(sock.outputStream)
                    val buf = ByteArray(64 * 1024)
                    val hello = FerrashProtocolV2.readFrameInto(inp, buf, ProtocolV2Constants.DEFAULT_CHUNK_BYTES)
                    val ack = V2FrameBody.SessionAck(
                        inReplyTo = if (badReplyTo) hello.header.msgId + 99L else hello.header.msgId,
                        protocolMinor = 0,
                        accepted = true,
                        deviceId = "mock-srv-r10",
                        deviceName = "MockSrv",
                        deviceType = DeviceType.WINDOWS,
                        serverNonce = FerrashTls.generateCsprngHex256(),
                        sessionId = "s-1",
                        negotiatedChunkBytes = ProtocolV2Constants.DEFAULT_CHUNK_BYTES,
                        receiveReady = true
                    )
                    FerrashProtocolV2.writeJsonFrame(out, MsgTypeV2.SESSION_ACK, 0, 0L, 5L, ack)
                    if (!badReplyTo) {
                        val off = FerrashProtocolV2.readFrameInto(inp, buf, ProtocolV2Constants.DEFAULT_CHUNK_BYTES).body as V2FrameBody.TransferOffer
                        val dec = V2FrameBody.TransferDecision(off.transferId, true, 256 * 1024)
                        // Non-monotonic server msg_id = 5 (replayed!)
                        FerrashProtocolV2.writeJsonFrame(out, MsgTypeV2.TRANSFER_DECISION, 0, 1L, if (nonMonotonicDecision) 5L else 6L, dec)
                    }
                    delay(100)
                    runCatching { sock.close() }
                    runCatching { ss.close() }
                }
                val res = V2TransferEngine.runV2SendTransfer(
                    req = SendTransferRequest(
                        transferId = "tx-r10-kt",
                        targetHost = "127.0.0.1",
                        targetPort = port,
                        targetName = "MockSrv",
                        expectedFingerprint = srvId.fingerprintHex,
                        files = listOf(LocalFileSource(sample, sample.name)),
                        local = local,
                        clientIdentity = cliId
                    ),
                    cancelHandle = TransferCancelHandle(),
                    onEvent = {}
                )
                srvJob.join()
                return res
            }

            val rBadReply = runMock(badReplyTo = true, nonMonotonicDecision = false)
            assertEquals(FerrashErrorCode.UNEXPECTED_MESSAGE, rBadReply.errorCode)

            val rNonMono = runMock(badReplyTo = false, nonMonotonicDecision = true)
            assertEquals(FerrashErrorCode.MALFORMED_FRAME, rNonMono.errorCode)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun r11_conflictingMdnsServiceDoesNotOverwriteDiscoveredAndIdleLanDeviceNotPruned() {
        val now = 1_000_000L
        val existing = Device(
            id = "peer-r11",
            name = "Desktop-PC",
            deviceType = DeviceType.WINDOWS,
            ipAddress = "192.168.1.25",
            port = 53317,
            status = ConnectionStatus.DISCOVERED,
            isManual = false,
            mdnsServiceName = "Ferrash-legit"
        )

        assertTrue(
            "Different mDNS service claiming same device_id must not overwrite fresh Discovered entry",
            FerrashViewModel.shouldRejectConflictingMdnsOverwrite(existing, "Ferrash-spoof", "192.168.1.99", isFresh = true)
        )
        assertFalse(
            "Same mDNS service and same IP refresh must be allowed",
            FerrashViewModel.shouldRejectConflictingMdnsOverwrite(existing, "Ferrash-legit", "192.168.1.25", isFresh = true)
        )
        // Idle healthy LAN device > 180s ago MUST NOT be pruned when not under pressure!
        val oldTs = now - 240_000L
        assertFalse(
            "Healthy idle LAN peer must not be pruned after 180s without table pressure",
            FerrashViewModel.shouldPruneStaleDiscovered(existing, oldTs, now, underPressure = false)
        )
        assertTrue(
            "Stale entry > 180s should be pruned under table pressure",
            FerrashViewModel.shouldPruneStaleDiscovered(existing, oldTs, now, underPressure = true)
        )

        // Link-local IPv4 (169.254.x.x) and private LAN IPv4 remain allowed
        assertTrue(MdnsDiscoveryManager.isAllowedDiscoveryAddress(InetAddress.getByName("169.254.10.20")))
        assertTrue(MdnsDiscoveryManager.isAllowedDiscoveryAddress(InetAddress.getByName("192.168.1.25")))
        assertFalse(MdnsDiscoveryManager.isAllowedDiscoveryAddress(InetAddress.getByName("8.8.8.8")))
    }

    @Test
    fun t1_isFreshReadsOldTimestampBeforeUpdatingAndAllowsExpiredReplacement() {
        val lastSeen = mutableMapOf<String, Long>()
        val initial = Device(
            id = "peer-t1",
            name = "Desktop-Legit",
            deviceType = DeviceType.WINDOWS,
            ipAddress = "192.168.1.25",
            candidateIps = listOf("192.168.1.25"),
            port = 53317,
            status = ConnectionStatus.DISCOVERED,
            isManual = false
        )

        // 1. First discovery at t = 1_000_000L
        val r1 = FerrashViewModel.applyDiscoveredUpsert(
            currentDevices = emptyList(),
            selectedTargetDeviceId = null,
            lastSeenMsMap = lastSeen,
            incoming = initial,
            incomingServiceName = "Ferrash-legit",
            nowMs = 1_000_000L
        )
        assertTrue(r1.accepted)
        assertEquals(1_000_000L, lastSeen["peer-t1"])

        // 2. Conflicting announcement at +60s (fresh) MUST be rejected and MUST NOT mutate lastSeen
        val spoof = initial.copy(
            name = "Attacker-PC",
            ipAddress = "192.168.1.99",
            candidateIps = listOf("192.168.1.99")
        )
        val r2 = FerrashViewModel.applyDiscoveredUpsert(
            currentDevices = r1.devices,
            selectedTargetDeviceId = r1.selectedTargetDeviceId,
            lastSeenMsMap = lastSeen,
            incoming = spoof,
            incomingServiceName = "Ferrash-spoof",
            nowMs = 1_060_000L
        )
        assertFalse("Fresh entry must not be overwritten by conflicting service", r2.accepted)
        assertEquals("192.168.1.25", r2.devices.single().ipAddress)
        assertEquals("Ferrash-legit", r2.devices.single().mdnsServiceName)
        assertEquals("Rejected announcement must not refresh lastSeenMs", 1_000_000L, lastSeen["peer-t1"])

        // 3. After stale TTL (> 180s), legit replacement announcement MUST replace stale entry
        val movedLegit = initial.copy(
            name = "Desktop-Legit-New",
            ipAddress = "192.168.1.42",
            candidateIps = listOf("192.168.1.42")
        )
        val r3 = FerrashViewModel.applyDiscoveredUpsert(
            currentDevices = r2.devices,
            selectedTargetDeviceId = r2.selectedTargetDeviceId,
            lastSeenMsMap = lastSeen,
            incoming = movedLegit,
            incomingServiceName = "Ferrash-legit-restarted",
            nowMs = 1_200_000L
        )
        assertTrue("Stale (> 180s) entry must be replaced by legit announcement", r3.accepted)
        assertEquals("192.168.1.42", r3.devices.single().ipAddress)
        assertEquals("Ferrash-legit-restarted", r3.devices.single().mdnsServiceName)
        assertEquals(1_200_000L, lastSeen["peer-t1"])
    }

    @Test
    fun t2a_sameFullnameDifferentIpRejectedWhileFreshAndRecoversAfterExpiry() {
        val lastSeen = mutableMapOf<String, Long>()
        val initial = Device(
            id = "peer-t2a",
            name = "Desktop-PC",
            deviceType = DeviceType.WINDOWS,
            ipAddress = "192.168.1.25",
            candidateIps = listOf("192.168.1.25"),
            port = 53317,
            status = ConnectionStatus.DISCOVERED,
            isManual = false
        )

        val r1 = FerrashViewModel.applyDiscoveredUpsert(
            currentDevices = emptyList(),
            selectedTargetDeviceId = null,
            lastSeenMsMap = lastSeen,
            incoming = initial,
            incomingServiceName = "Ferrash-same-name",
            nowMs = 2_000_000L
        )
        assertTrue(r1.accepted)

        // Attacker uses the EXACT SAME device_id AND mdnsServiceName, but different IP while fresh (+60s)
        val spoofSameName = initial.copy(
            ipAddress = "192.168.1.99",
            candidateIps = listOf("192.168.1.99")
        )
        val r2 = FerrashViewModel.applyDiscoveredUpsert(
            currentDevices = r1.devices,
            selectedTargetDeviceId = r1.selectedTargetDeviceId,
            lastSeenMsMap = lastSeen,
            incoming = spoofSameName,
            incomingServiceName = "Ferrash-same-name",
            nowMs = 2_060_000L
        )
        assertFalse("Same service name with different IP must be rejected while fresh", r2.accepted)
        assertEquals("192.168.1.25", r2.devices.single().ipAddress)
        assertEquals(2_000_000L, lastSeen["peer-t2a"])

        // Once expired (> 180s), a legitimate peer that changed IP recovers cleanly
        val legitNewIp = initial.copy(
            ipAddress = "192.168.1.88",
            candidateIps = listOf("192.168.1.88")
        )
        val r3 = FerrashViewModel.applyDiscoveredUpsert(
            currentDevices = r2.devices,
            selectedTargetDeviceId = r2.selectedTargetDeviceId,
            lastSeenMsMap = lastSeen,
            incoming = legitNewIp,
            incomingServiceName = "Ferrash-same-name",
            nowMs = 2_200_000L
        )
        assertTrue("Expired (> 180s) entry must allow IP recovery for legit peer", r3.accepted)
        assertEquals("192.168.1.88", r3.devices.single().ipAddress)
        assertEquals(2_200_000L, lastSeen["peer-t2a"])
    }

    @Test
    fun t3_androidRealBasePathAnd255ByteComponentEnforcedBeforeApproval(): Unit = runBlocking {
        val dir = Files.createTempDirectory("ferrash-t3-path").toFile()
        try {
            val realStorage = DirectoryTransferStorage(dir)
            val realBaseLen = realStorage.destinationBasePathByteLength()
            assertTrue("Real base path byte length must reflect actual directory", realBaseLen >= dir.absolutePath.toByteArray(Charsets.UTF_8).size)

            // 1. 600-byte CJK filename (200 code points <= 200 scalar cap, but 600 UTF-8 bytes > 255B ext4/F2FS limit) -> REJECTED!
            val cjk600 = "\u6F22".repeat(200)
            assertEquals(600, cjk600.toByteArray(Charsets.UTF_8).size)
            val cjkErr = ProtocolConstants.validateManifestPathsAndCollisions(
                entries = listOf(cjk600 to null),
                basePathByteLength = realBaseLen
            )
            assertNotNull("600-byte CJK filename must be rejected before approval", cjkErr)
            assertTrue(cjkErr!!.contains("255"))

            // 2. Normal Indonesian/Unicode filenames & deep legitimate folders (> 240 chars) -> ACCEPTED!
            val deepLegitRel = "arsip_proyek_2026/divisi_keuangan_jakarta/laporan_triwulan_keempat/" +
                "dokumen_audit_internal_resmi/lampiran_foto_kegiatan_lapangan/subbagian_operasional/" +
                "berkas_final_terverifikasi/rekapitulasi_semester_dua_tahun_anggaran/" +
                "Laporan Keuangan — Kafe Éclair 日本語.pdf"
            assertTrue("Test path must exceed legacy 240-char cap", deepLegitRel.length > 240)
            assertNull(
                "Normal Unicode filename & deep legitimate folder must be accepted",
                ProtocolConstants.validateManifestPathsAndCollisions(
                    entries = listOf("Laporan Keuangan — Kafe Éclair 日本語.pdf" to deepLegitRel),
                    basePathByteLength = realBaseLen
                )
            )

            // 3. Relative path that pushes real destination base path over 4000 bytes -> REJECTED BEFORE APPROVAL!
            val deepBaseStorage = object : TransferDestinationStorage {
                override fun availableFreeBytes(): Long = Long.MAX_VALUE
                override fun destinationBasePathByteLength(): Int = 3850
                override fun findExistingConflicts(fileNames: List<String>): List<String> = emptyList()
                override fun createTempPart(): TempPartHandle = throw UnsupportedOperationException()
                override fun commitTempFile(tempPart: TempPartHandle, fileName: String, resolution: ConflictResolution, relativePath: String?): String = ""
            }
            val rel200 = "${"a".repeat(90)}/${"b".repeat(90)}/notes.txt" // ~191 bytes; 3850 + 1 + 191 = 4042 > 4000
            val srvId = FerrashTls.generateIdentity("srv-t3")
            val serverSocket = FerrashTls.createServerSocket(srvId, 0)
            val port = serverSocket.localPort
            try {
                var approvalCalled = false
                val srvJob = launch(Dispatchers.IO) {
                    val sock = serverSocket.accept() as SSLSocket
                    sock.startHandshake()
                    val input = DataInputStream(BufferedInputStream(sock.inputStream))
                    val output = BufferedOutputStream(sock.outputStream)
                    val offer = IncomingOfferPayload(
                        transferId = "tx-t3-overflow",
                        senderId = "sender-t3",
                        senderName = "SenderT3",
                        senderType = DeviceType.WINDOWS,
                        senderIp = "127.0.0.1",
                        senderFingerprint = null,
                        authenticatedFingerprint = null,
                        files = listOf(TransferFileMeta("notes.txt", 16L, rel200))
                    )
                    TransferReceiver.handleIncomingTransfer(
                        socket = sock,
                        input = input,
                        output = output,
                        offer = offer,
                        receiveReady = true,
                        storage = deepBaseStorage,
                        cancelHandle = TransferCancelHandle(),
                        onEvent = { ev ->
                            if (ev is TransferEvent.IncomingOffer) {
                                approvalCalled = true
                                ev.handle.decision.complete(IncomingApproval(accepted = true))
                            }
                        }
                    )
                    runCatching { sock.close() }
                }

                val cliConn = FerrashTls.connectTls("127.0.0.1", port, 3000, 3000, srvId.fingerprintHex)
                val cliIn = DataInputStream(BufferedInputStream(cliConn.socket.inputStream))
                val frame = FerrashProtocol.readWireFrame(cliIn, ByteArray(2048))
                val decision = (frame as com.ferrash.app.network.WireFrame.Json).message as ProtocolMessage.TransferDecision
                assertFalse("Oversized absolute path must be rejected before transfer begins", decision.accepted)
                assertFalse("Approval callback must NOT be invoked when path precheck fails", approvalCalled)
                cliConn.socket.close()
                srvJob.join()
            } finally {
                serverSocket.close()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun r14_validManifestExact2000FilesAccepted() {
        val entries = List(2_000) { i ->
            val name = String.format(Locale.US, "file_%04d.txt", i)
            val rel = String.format(Locale.US, "batch_%02d/%s", i / 100, name)
            FileEntryV2(index = i, name = name, sizeBytes = 32L, relativePath = rel)
        }
        val (inline, pages) = FerrashProtocolV2.paginateManifest("tx-r14-2k", entries)
        assertTrue(inline.isEmpty())
        assertTrue(pages.isNotEmpty())
        val reassembled = pages.flatMap { it.files }
        assertEquals(2_000, reassembled.size)
        assertEquals(
            FerrashProtocolV2.computeManifestSha256(entries),
            FerrashProtocolV2.computeManifestSha256(reassembled)
        )
        assertNull(
            "Exact 2,000-file valid manifest must pass collision & path validation",
            ProtocolConstants.validateManifestPathsAndCollisions(entries.map { it.name to it.relativePath })
        )
    }
}
