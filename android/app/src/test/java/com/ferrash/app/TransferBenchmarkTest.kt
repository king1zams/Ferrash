package com.ferrash.app

import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashConnection
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.settings.TrustedDevice
import com.ferrash.app.transfer.DirectoryTransferStorage
import com.ferrash.app.transfer.LocalFileSource
import com.ferrash.app.transfer.ReceivePolicy
import com.ferrash.app.transfer.ResumeStore
import com.ferrash.app.transfer.SendTransferRequest
import com.ferrash.app.transfer.V2TransferEngine
import com.ferrash.app.transfer.V2TransferState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Reproducible Android/Kotlin engine loopback benchmark (runs 3 iterations per workload).
 *
 * Run explicitly:
 *   gradle -p android :app:testDebugUnitTest --tests com.ferrash.app.TransferBenchmarkTest --info
 */
class TransferBenchmarkTest {

    private fun makeTempDir(label: String): File =
        File(System.getProperty("java.io.tmpdir"), "ferrash-kt-bench-$label-${UUID.randomUUID()}").apply { mkdirs() }

    @Test
    fun benchmarkKotlinV2LoopbackWorkloads(): Unit = runBlocking {
        val runs = 3
        val srcDir = makeTempDir("src")
        val dstDir = makeTempDir("dst")
        val srvId = FerrashTls.generateIdentity("kt-bench-srv")
        val cliId = FerrashTls.generateIdentity("kt-bench-cli")
        val trusted = listOf(TrustedDevice("kt-bench-cli", "KtCli", DeviceType.ANDROID, cliId.fingerprintHex))

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val started = CompletableDeferred<Int>()
        val server = FerrashTlsServer(
            scope = scope,
            identityProvider = { LocalIdentity("kt-bench-srv", "KtSrv", DeviceType.ANDROID, 0, srvId.fingerprintHex, true) },
            storageProvider = { DirectoryTransferStorage(dstDir) },
            cancelRegistry = ConcurrentHashMap(),
            onConnectionEvent = { if (it is ConnectionEvent.ListenerStarted) started.complete(it.port) },
            onTransferEvent = {},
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
        server.start(srvId, 0)
        val port = withTimeout(5_000) { started.await() }
        val cliLocal = LocalIdentity("kt-bench-cli", "KtCli", DeviceType.ANDROID, 54400, cliId.fingerprintHex, true)

        // 1. Handshake setup latency (5 runs)
        val hsMs = ArrayList<Double>(5)
        repeat(5) {
            val t0 = System.nanoTime()
            val res = FerrashConnection.connectAndHandshake(
                host = "127.0.0.1",
                port = port,
                local = cliLocal,
                isManual = true,
                expectedFingerprint = srvId.fingerprintHex,
                clientIdentity = cliId
            )
            assertTrue("Handshake failed: ${res.exceptionOrNull()}", res.isSuccess)
            hsMs.add((System.nanoTime() - t0) / 1_000_000.0)
        }
        println(
            String.format(
                Locale.US,
                "KOTLIN_HANDSHAKE_MS avg=%.2f min=%.2f max=%.2f runs=5",
                hsMs.average(), hsMs.min(), hsMs.max()
            )
        )

        // Prepare workloads
        val f16m = File(srcDir, "large_16mb.bin").apply { writeBytes(ByteArray(16 * 1024 * 1024) { (it % 251).toByte() }) }
        val small50 = (0 until 50).map { i ->
            val f = File(srcDir, "s_${"%02d".format(i)}.bin").apply { writeBytes(ByteArray(64 * 1024) { 0x5A }) }
            LocalFileSource(f)
        }
        val folder25 = (0 until 25).map { i ->
            val rel = "KtFolder/G_${i / 5}/S_${i % 3}/item_${"%02d".format(i)}.bin"
            val f = File(srcDir, rel).apply {
                parentFile?.mkdirs()
                writeBytes(ByteArray(204_800) { 0x3C })
            }
            LocalFileSource(f, f.name, relativePath = rel)
        }

        val workloads = listOf(
            Triple("16 MiB single", listOf(LocalFileSource(f16m)), 16.0),
            Triple("50 x 64 KiB (3.12M)", small50, (50.0 * 64.0) / 1024.0),
            Triple("Folder 25f (4.88M)", folder25, (25.0 * 204_800.0) / (1024.0 * 1024.0))
        )

        val rt = Runtime.getRuntime()
        val heapBeforeMb = (rt.totalMemory() - rt.freeMemory()) / (1024.0 * 1024.0)

        for ((label, sources, mib) in workloads) {
            val times = ArrayList<Double>(runs)
            val speeds = ArrayList<Double>(runs)
            repeat(runs) { r ->
                val t0 = System.nanoTime()
                val out = V2TransferEngine.runV2SendTransfer(
                    req = SendTransferRequest(
                        transferId = "kt-bench-$r-${UUID.randomUUID()}",
                        targetHost = "127.0.0.1",
                        targetPort = port,
                        targetName = "KtSrv",
                        expectedFingerprint = srvId.fingerprintHex,
                        files = sources,
                        local = cliLocal,
                        clientIdentity = cliId
                    ),
                    cancelHandle = TransferCancelHandle(),
                    preferredChunkBytes = 128 * 1024,
                    onEvent = {}
                )
                val sec = (System.nanoTime() - t0) / 1_000_000_000.0
                assertEquals("err=${out.errorMessage}", V2TransferState.COMPLETED, out.finalState)
                times.add(sec * 1000.0)
                speeds.add(mib / sec)
            }
            println(
                String.format(
                    Locale.US,
                    "KOTLIN_BENCH | %-20s | avg_ms=%8.2f | avg_mbps=%7.2f | range=%.2f-%.2f",
                    label, times.average(), speeds.average(), speeds.min(), speeds.max()
                )
            )
        }

        val heapAfterMb = (rt.totalMemory() - rt.freeMemory()) / (1024.0 * 1024.0)
        println(String.format(Locale.US, "KOTLIN_JVM_HEAP_MB before=%.2f after=%.2f", heapBeforeMb, heapAfterMb))

        server.stop()
        scope.cancel()
        srcDir.deleteRecursively()
        dstDir.deleteRecursively()
    }
}
