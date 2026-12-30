package com.ferrash.app

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashConnection
import com.ferrash.app.network.FerrashProtocolV2
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.FileEntryV2
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.settings.TrustedDevice
import com.ferrash.app.transfer.ClientResumeHandleV2
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.LocalFileSource
import com.ferrash.app.transfer.ReceivePolicy
import com.ferrash.app.transfer.ResumeStore
import com.ferrash.app.transfer.SendTransferRequest
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.V2TransferEngine
import com.ferrash.app.transfer.V2TransferState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * LIVE Bidirectional Cross-Platform Wire Interop Test:
 * Actual Rust (Windows) `v2_interop_peer` <-> Actual Kotlin (Android) `V2TransferEngine` / `FerrashTlsServer`
 * over TLS 1.3 + ALPN `"ferrash/2"` + mTLS + SHA-256 + Folder Preservation + 5-Message Resume.
 */
class CrossPlatformV2InteropTest {

    private fun findRustInteropBinary(): File? {
        val candidates = listOf(
            File("../target/debug/examples/v2_interop_peer.exe"),
            File("../../target/debug/examples/v2_interop_peer.exe"),
            File("../target/release/examples/v2_interop_peer.exe"),
            File("../../target/release/examples/v2_interop_peer.exe")
        )
        return candidates.firstOrNull { it.exists() && it.canExecute() }
    }

    private fun makeTempDir(label: String): File {
        val dir = File(System.getProperty("java.io.tmpdir"), "ferrash-xplat-$label-${UUID.randomUUID()}")
        dir.mkdirs()
        return dir
    }

    @Test
    fun androidKotlinClientToWindowsRustServerV2TransferAndResume(): Unit = runBlocking {
        val bin = findRustInteropBinary()
        assumeTrue("Rust v2_interop_peer example binary not built; skipping live interop test.", bin != null)

        val srcDir = makeTempDir("k2r-src")
        val dstDir = makeTempDir("k2r-dst")
        val androidTls = FerrashTls.generateIdentity("android-xplat-cli")
        val androidLocal = LocalIdentity(
            deviceId = "android-xplat-cli",
            deviceName = "AndroidXPlat",
            deviceType = DeviceType.ANDROID,
            listenPort = 54200,
            certFingerprint = androidTls.fingerprintHex,
            receiveReady = true
        )

        // Prepare source files: nested folder text, 300 KiB binary, and 384 KiB file for cross-platform RESUME!
        val nestedText = File(srcDir, "FromAndroid/Sub/hello_rust.txt").apply {
            parentFile?.mkdirs()
            writeText("Hello Windows Rust from Android Kotlin over Protocol v2!")
        }
        val bin300kBytes = ByteArray(300 * 1024) { i -> ((i * 37 + 5) % 251).toByte() }
        val bin300k = File(srcDir, "binary_300k.bin").apply { writeBytes(bin300kBytes) }
        val resumeBytes = ByteArray(384 * 1024) { i -> ((i * 61 + 13) % 253).toByte() }
        val resumeSrcFile = File(srcDir, "cross_resume.bin").apply { writeBytes(resumeBytes) }

        val proc = ProcessBuilder(
            bin!!.absolutePath,
            "server",
            dstDir.absolutePath,
            androidLocal.deviceId,
            androidTls.fingerprintHex,
            resumeSrcFile.absolutePath
        ).redirectErrorStream(false).start()

        try {
            val reader = BufferedReader(InputStreamReader(proc.inputStream))
            val readyLine = reader.readLine()
            assertTrue("Expected READY line from Rust server, got: $readyLine", readyLine != null && readyLine.startsWith("READY "))
            val parts = readyLine!!.split(" ")
            val rustPort = parts[1].toInt()
            val rustFp = parts[2]
            val resumeToken = parts[3]

            // 1. Live ALPN "ferrash/2" Handshake: Android Kotlin -> Windows Rust
            val handshake = FerrashConnection.connectAndHandshake(
                host = "127.0.0.1",
                port = rustPort,
                local = androidLocal,
                isManual = true,
                expectedFingerprint = rustFp,
                clientIdentity = androidTls
            )
            assertTrue("Handshake failed: ${handshake.exceptionOrNull()}", handshake.isSuccess)
            assertEquals("2.0", handshake.getOrThrow().protocolVersion)
            assertEquals("rust-interop-srv", handshake.getOrThrow().id)

            // 2. Live Protocol v2 Transfer (Nested folder + binary): Android Kotlin -> Windows Rust
            val req = SendTransferRequest(
                transferId = "tx-kotlin-to-rust-v2",
                targetHost = "127.0.0.1",
                targetPort = rustPort,
                targetName = "RustInteropSrv",
                expectedFingerprint = rustFp,
                files = listOf(
                    LocalFileSource(nestedText, "hello_rust.txt", relativePath = "FromAndroid/Sub/hello_rust.txt"),
                    LocalFileSource(bin300k, "binary_300k.bin", relativePath = null)
                ),
                local = androidLocal,
                clientIdentity = androidTls
            )
            val sendOutcome = V2TransferEngine.runV2SendTransfer(
                req = req,
                cancelHandle = TransferCancelHandle(),
                preferredChunkBytes = 128 * 1024,
                onEvent = {}
            )
            assertEquals("Kotlin->Rust failed: ${sendOutcome.errorMessage}", V2TransferState.COMPLETED, sendOutcome.finalState)
            assertNull(sendOutcome.errorCode)

            assertEquals(
                "Hello Windows Rust from Android Kotlin over Protocol v2!",
                File(dstDir, "FromAndroid/Sub/hello_rust.txt").readText()
            )
            assertArrayEquals(bin300kBytes, File(dstDir, "binary_300k.bin").readBytes())

            // 3. Live Cross-Platform 5-Message Resume: Android Kotlin -> Windows Rust (128 KiB pre-seeded -> 384 KiB final!)
            val resumeEntry = FileEntryV2(0, "cross_resume.bin", resumeBytes.size.toLong(), null)
            val manifestSha = FerrashProtocolV2.computeManifestSha256(listOf(resumeEntry))
            val resumeHandle = ClientResumeHandleV2(
                transferId = "tx-cross-resume-1",
                resumeToken = resumeToken,
                manifestSha256 = manifestSha,
                targetHost = "127.0.0.1",
                targetPort = rustPort,
                targetName = "RustInteropSrv",
                expectedFingerprint = rustFp,
                files = listOf(LocalFileSource(resumeSrcFile) to resumeEntry)
            )
            val resumeOutcome = V2TransferEngine.runV2ResumeFile(
                handle = resumeHandle,
                fileIndex = 0,
                local = androidLocal,
                clientIdentity = androidTls,
                cancelHandle = TransferCancelHandle(),
                onEvent = {}
            )
            assertEquals("Kotlin->Rust Resume failed: ${resumeOutcome.errorMessage}", V2TransferState.COMPLETED, resumeOutcome.finalState)
            assertArrayEquals(resumeBytes, File(dstDir, "cross_resume.bin").readBytes())
        } finally {
            runCatching { proc.outputStream.write("STOP\n".toByteArray()); proc.outputStream.flush(); proc.outputStream.close() }
            proc.waitFor(5, TimeUnit.SECONDS)
            proc.destroyForcibly()
            srcDir.deleteRecursively()
            dstDir.deleteRecursively()
        }
    }

    @Test
    fun windowsRustClientToAndroidKotlinServerV2Transfer(): Unit = runBlocking {
        val bin = findRustInteropBinary()
        assumeTrue("Rust v2_interop_peer example binary not built; skipping live interop test.", bin != null)

        val workDir = makeTempDir("r2k-work")
        val dstDir = makeTempDir("r2k-dst")
        val rustIdDir = File(workDir, "rust_id").apply { mkdirs() }

        // 1. Initialize Rust persistent client identity and capture its SHA-256 fingerprint for Auto Accept
        val initProc = ProcessBuilder(bin!!.absolutePath, "init-id", rustIdDir.absolutePath).start()
        val rustClientFp = BufferedReader(InputStreamReader(initProc.inputStream)).readLine()?.trim()
        assertEquals(0, initProc.waitFor())
        assertTrue("Valid 64-char Rust client fingerprint required", rustClientFp != null && rustClientFp.length == 64)

        val androidSrvTls = FerrashTls.generateIdentity("android-xplat-srv")
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val completed = CompletableDeferred<TransferEvent.Completed>()

        val trusted = listOf(
            TrustedDevice("rust-interop-cli", "RustInteropCli", DeviceType.WINDOWS, rustClientFp!!)
        )
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = {
                LocalIdentity("android-xplat-srv", "AndroidInteropSrv", DeviceType.ANDROID, 0, androidSrvTls.fingerprintHex, true)
            },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = { if (it is TransferEvent.Completed) completed.complete(it) },
            policyProvider = {
                ReceivePolicy(
                    receiveReady = true,
                    autoAcceptEnabled = true,
                    defaultConflictResolution = ConflictResolution.REPLACE,
                    trustedDevices = trusted
                )
            },
            resumeStore = ResumeStore(File(dstDir, ".resume"))
        )
        server.start(androidSrvTls, 0)
        val androidPort = withTimeout(5_000) { started.await() }

        try {
            val payloadBytes = ByteArray(256 * 1024) { i -> ((i * 29 + 7) % 251).toByte() }
            val srcFile = File(workDir, "hello_android.bin").apply { writeBytes(payloadBytes) }

            // 2. Execute REAL Rust v2 sender against live Android Kotlin FerrashTlsServer!
            val clientProc = ProcessBuilder(
                bin.absolutePath,
                "client",
                androidPort.toString(),
                androidSrvTls.fingerprintHex,
                srcFile.absolutePath,
                "FromWindows/Docs/hello_android.bin",
                rustIdDir.absolutePath
            ).redirectErrorStream(true).start()

            val outputText = clientProc.inputStream.bufferedReader().readText()
            val finished = clientProc.waitFor(20, TimeUnit.SECONDS)
            assertTrue("Rust client timed out. Output: $outputText", finished)
            assertEquals("Rust client failed. Output: $outputText", 0, clientProc.exitValue())

            val done = withTimeout(5_000) { completed.await() }
            assertEquals(listOf("FromWindows/Docs/hello_android.bin"), done.savedLabels)
            assertArrayEquals(payloadBytes, File(dstDir, "FromWindows/Docs/hello_android.bin").readBytes())
        } finally {
            server.stop()
            scope.cancel()
            workDir.deleteRecursively()
            dstDir.deleteRecursively()
        }
    }
}
