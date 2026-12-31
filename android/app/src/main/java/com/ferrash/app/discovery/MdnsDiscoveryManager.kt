package com.ferrash.app.discovery

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.annotation.RequiresApi
import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.Device
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.FerrashDiagLog
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.LocalIdentity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor

/** Event hasil penemuan perangkat melalui Android NSD (mDNS). */
sealed class DiscoveryEvent {
    data class DeviceUpserted(val serviceName: String, val device: Device) : DiscoveryEvent()
    data class DeviceRemoved(val serviceName: String) : DiscoveryEvent()
    data class StatusChanged(val scanning: Boolean, val message: String) : DiscoveryEvent()
    data class Error(val message: String) : DiscoveryEvent()
}

/**
 * Mengelola pendaftaran layanan dan pencarian perangkat Ferrash via Android NsdManager (`_ferrash._tcp.`).
 * Kompatibel dengan TXT record Ferrash Windows v1 & v2 (`id`, `name`, `dtype`, `ver`, `pv`, `ready`).
 *
 * - API 34+: menggunakan `registerServiceInfoCallback` dengan dukungan dual-stack IPv4 & IPv6 (`hostAddresses`).
 * - API 29–33: menggunakan antrean serial `resolveService` agar terhindar dari `FAILURE_ALREADY_ACTIVE`.
 * - TXT `ready` hanya merupakan petunjuk ketersediaan UI; autentikasi & kebijakan terima selalu divalidasi di receiver TLS.
 */
class MdnsDiscoveryManager(
    context: Context,
    private val scope: CoroutineScope,
    private val onEvent: (DiscoveryEvent) -> Unit
) {
    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

    private var multicastLock: WifiManager.MulticastLock? = null
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var registeredServiceName: String? = null

    private val resolveQueue = Channel<NsdServiceInfo>(
        capacity = RESOLVE_QUEUE_CAPACITY,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    private var resolverJob: Job? = null
    private val serviceToDeviceId = ConcurrentHashMap<String, String>()
    private val activeInfoCallbacks = ConcurrentHashMap<String, Any>()

    @Volatile
    private var currentLocalId: String = ""

    fun start(identity: LocalIdentity) {
        stop()
        currentLocalId = identity.deviceId

        val manager = nsdManager
        if (manager == null) {
            onEvent(DiscoveryEvent.Error("Layanan NSD/mDNS tidak tersedia pada perangkat ini."))
            return
        }

        acquireMulticastLock()
        registerLocalService(manager, identity)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startSerialResolver(manager)
        }
        startBrowsing(manager)
    }

    fun stop() {
        val manager = nsdManager
        discoveryListener?.let { listener ->
            runCatching { manager?.stopServiceDiscovery(listener) }
        }
        discoveryListener = null

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && manager != null) {
            unregisterAllApi34Callbacks(manager)
        }
        activeInfoCallbacks.clear()

        registrationListener?.let { listener ->
            runCatching { manager?.unregisterService(listener) }
        }
        registrationListener = null
        registeredServiceName = null

        resolverJob?.cancel()
        resolverJob = null
        serviceToDeviceId.clear()

        releaseMulticastLock()
    }

    private fun registerLocalService(manager: NsdManager, identity: LocalIdentity) {
        val shortId = identity.deviceId.filter { it.isLetterOrDigit() }.take(8).ifEmpty { "android" }
        val serviceInfo = NsdServiceInfo().apply {
            serviceName = "ferrash-$shortId"
            serviceType = ProtocolConstants.MDNS_SERVICE_TYPE
            port = identity.listenPort
            // Keep ver=1.0 for legacy v1 discovery compatibility while advertising v2 via pv=2.0,1.0
            setAttribute("id", identity.deviceId)
            setAttribute("name", identity.deviceName)
            setAttribute("dtype", identity.deviceType.protocolValue)
            setAttribute("ver", ProtocolConstants.PROTOCOL_VERSION)
            setAttribute("pv", "2.0,1.0")
            setAttribute("ready", if (identity.receiveReady) "1" else "0")
        }

        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(info: NsdServiceInfo) {
                registeredServiceName = info.serviceName
                FerrashDiagLog.log(
                    "Discovery",
                    "mdns_reg_succeeded",
                    "service" to info.serviceName,
                    "port" to identity.listenPort.toString(),
                    "ready" to if (identity.receiveReady) "1" else "0"
                )
            }

            override fun onRegistrationFailed(info: NsdServiceInfo, errorCode: Int) {
                FerrashDiagLog.log("Discovery", "DISCOVERY_FAILURE", "code" to errorCode.toString())
                onEvent(DiscoveryEvent.Error("Gagal mendaftarkan iklan mDNS (kode $errorCode)."))
            }

            override fun onServiceUnregistered(info: NsdServiceInfo) {
                registeredServiceName = null
                FerrashDiagLog.log("Discovery", "mdns_unregistered", "service" to info.serviceName)
            }

            override fun onUnregistrationFailed(info: NsdServiceInfo, errorCode: Int) = Unit
        }
        registrationListener = listener
        FerrashDiagLog.log(
            "Discovery",
            "mdns_reg_started",
            "port" to identity.listenPort.toString(),
            "ready" to if (identity.receiveReady) "1" else "0"
        )
        runCatching {
            manager.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, listener)
        }.onFailure {
            onEvent(DiscoveryEvent.Error("Tidak dapat mendaftarkan mDNS: ${it.message}"))
        }
    }

    private fun startBrowsing(manager: NsdManager) {
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {
                onEvent(DiscoveryEvent.StatusChanged(true, "Memindai perangkat Ferrash di LAN (mDNS)..."))
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!serviceInfo.serviceType.contains("_ferrash._tcp")) return
                if (serviceInfo.serviceName == registeredServiceName) return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    registerApi34ServiceCallback(manager, serviceInfo)
                } else {
                    resolveQueue.trySend(serviceInfo)
                }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    unregisterApi34Callback(manager, serviceInfo.serviceName)
                }
                serviceToDeviceId.remove(serviceInfo.serviceName)
                onEvent(DiscoveryEvent.DeviceRemoved(serviceInfo.serviceName))
            }

            override fun onDiscoveryStopped(serviceType: String) {
                onEvent(DiscoveryEvent.StatusChanged(false, "Pencarian perangkat dihentikan"))
            }

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                onEvent(DiscoveryEvent.Error("Gagal memulai mDNS discovery (kode $errorCode)."))
                runCatching { manager.stopServiceDiscovery(this) }
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = Unit
        }
        discoveryListener = listener
        runCatching {
            manager.discoverServices(
                ProtocolConstants.MDNS_SERVICE_TYPE,
                NsdManager.PROTOCOL_DNS_SD,
                listener
            )
        }.onFailure {
            onEvent(DiscoveryEvent.Error("Gagal memulai NSD browse: ${it.message}"))
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun registerApi34ServiceCallback(manager: NsdManager, serviceInfo: NsdServiceInfo) {
        val svcName = serviceInfo.serviceName
        if (activeInfoCallbacks.containsKey(svcName)) return
        val executor = Executor { command -> scope.launch(Dispatchers.IO) { command.run() } }
        val callback = object : NsdManager.ServiceInfoCallback {
            override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {
                activeInfoCallbacks.remove(svcName)
            }

            override fun onServiceUpdated(updated: NsdServiceInfo) {
                val device = parseResolvedService(updated, currentLocalId) ?: return
                serviceToDeviceId[updated.serviceName] = device.id
                onEvent(DiscoveryEvent.DeviceUpserted(updated.serviceName, device))
            }

            override fun onServiceLost() {
                activeInfoCallbacks.remove(svcName)
                serviceToDeviceId.remove(svcName)
                onEvent(DiscoveryEvent.DeviceRemoved(svcName))
            }

            override fun onServiceInfoCallbackUnregistered() {
                activeInfoCallbacks.remove(svcName)
            }
        }
        activeInfoCallbacks[svcName] = callback
        runCatching {
            manager.registerServiceInfoCallback(serviceInfo, executor, callback)
        }.onFailure {
            activeInfoCallbacks.remove(svcName)
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun unregisterApi34Callback(manager: NsdManager, serviceName: String) {
        val cb = activeInfoCallbacks.remove(serviceName) as? NsdManager.ServiceInfoCallback ?: return
        runCatching { manager.unregisterServiceInfoCallback(cb) }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun unregisterAllApi34Callbacks(manager: NsdManager) {
        for ((_, raw) in activeInfoCallbacks) {
            val cb = raw as? NsdManager.ServiceInfoCallback ?: continue
            runCatching { manager.unregisterServiceInfoCallback(cb) }
        }
    }

    private fun startSerialResolver(manager: NsdManager) {
        resolverJob?.cancel()
        resolverJob = scope.launch(Dispatchers.IO) {
            for (serviceInfo in resolveQueue) {
                val resolved = resolveSingleService(manager, serviceInfo) ?: continue
                val device = parseResolvedService(resolved, currentLocalId) ?: continue
                serviceToDeviceId[resolved.serviceName] = device.id
                onEvent(DiscoveryEvent.DeviceUpserted(resolved.serviceName, device))
            }
        }
    }

    @Suppress("DEPRECATION")
    private suspend fun resolveSingleService(
        manager: NsdManager,
        serviceInfo: NsdServiceInfo
    ): NsdServiceInfo? {
        val deferred = CompletableDeferred<NsdServiceInfo?>()
        val listener = object : NsdManager.ResolveListener {
            override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {
                deferred.complete(null)
            }

            override fun onServiceResolved(info: NsdServiceInfo) {
                deferred.complete(info)
            }
        }
        runCatching {
            manager.resolveService(serviceInfo, listener)
        }.onFailure {
            deferred.complete(null)
        }
        return withTimeoutOrNull(3_000L) { deferred.await() }
    }

    @Suppress("DEPRECATION")
    private fun parseResolvedService(info: NsdServiceInfo, localDeviceId: String): Device? {
        val attrs = info.attributes ?: emptyMap()
        val rawId = attrs["id"]?.toString(Charsets.UTF_8)?.trim() ?: return null
        val deviceId = runCatching { FerrashProtocol.validateDeviceId(rawId) }.getOrNull() ?: return null
        if (deviceId == localDeviceId) return null

        val rawName = attrs["name"]?.toString(Charsets.UTF_8)?.trim().takeIf { !it.isNullOrEmpty() }
            ?: info.serviceName
        val safeName = runCatching { FerrashProtocol.sanitizeDeviceName(rawName) }.getOrNull() ?: return null

        val port = info.port
        if (!ProtocolConstants.isValidPort(port)) return null

        val pvRaw = attrs["pv"]?.toString(Charsets.UTF_8)?.trim()
        val verRaw = attrs["ver"]?.toString(Charsets.UTF_8)?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: ProtocolConstants.PROTOCOL_VERSION

        val advertisedVersions = pvRaw?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        val supportsV2 = advertisedVersions.any { it.startsWith("2.") } || verRaw.startsWith("2.")
        val supportsV1 = advertisedVersions.any { FerrashProtocol.isCompatibleProtocol(it) } ||
            FerrashProtocol.isCompatibleProtocol(verRaw)
        if (!supportsV2 && !supportsV1) return null

        val displayVersion = if (supportsV2) "2.0" else verRaw
        val readyAttr = attrs["ready"]?.toString(Charsets.UTF_8)?.trim()
        val receiveReady = readyAttr != "0"

        val deviceType = DeviceType.fromProtocolValue(attrs["dtype"]?.toString(Charsets.UTF_8))

        val candidates: List<InetAddress> = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            info.hostAddresses.ifEmpty { listOfNotNull(info.host) }
        } else {
            listOfNotNull(info.host)
        }).filter { isAllowedDiscoveryAddress(it) }
        if (candidates.isEmpty()) return null
        val hostAddress = selectPreferredHostAddress(candidates) ?: return null
        val rawCandidates = candidates.mapNotNull { it.hostAddress }.distinct()
        val orderedCandidates = com.ferrash.app.network.ConnectionDiagnostics
            .parseAndOrderCandidates(rawCandidates, port)
            .first
            .map { it.raw }
            .take(MAX_CANDIDATE_IPS_PER_DEVICE)
            .ifEmpty { listOf(hostAddress) }

        return Device(
            id = deviceId,
            name = safeName,
            deviceType = deviceType,
            ipAddress = orderedCandidates.firstOrNull() ?: hostAddress,
            candidateIps = orderedCandidates,
            port = port,
            protocolVersion = displayVersion,
            status = ConnectionStatus.DISCOVERED,
            isManual = false,
            receiveReady = receiveReady
        )
    }

    private fun acquireMulticastLock() {
        runCatching {
            val lock = wifiManager?.createMulticastLock("ferrash-mdns")?.apply {
                setReferenceCounted(false)
                acquire()
            }
            multicastLock = lock
        }
    }

    private fun releaseMulticastLock() {
        runCatching {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
            multicastLock = null
        }
    }

    companion object {
        const val RESOLVE_QUEUE_CAPACITY = 64
        const val MAX_CANDIDATE_IPS_PER_DEVICE = 4

        /**
         * Filters mDNS-advertised addresses to local-LAN-only candidates (F8):
         * rejects loopback, unspecified, multicast, broadcast, bare unscoped IPv6 link-local,
         * public routable IPv4, and off-link public IPv6.
         */
        fun isAllowedDiscoveryAddress(addr: InetAddress): Boolean {
            if (addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isMulticastAddress) {
                return false
            }
            if (addr is Inet4Address) {
                val b = addr.address
                val o0 = b[0].toInt() and 0xFF
                val o1 = b[1].toInt() and 0xFF
                val o2 = b[2].toInt() and 0xFF
                val o3 = b[3].toInt() and 0xFF
                if (o0 == 255 && o1 == 255 && o2 == 255 && o3 == 255) return false
                // Allow RFC 1918 private, CGNAT (100.64.0.0/10 e.g. Tailscale), and link-local (169.254.0.0/16)
                val isPrivate = o0 == 10 ||
                    (o0 == 172 && o1 in 16..31) ||
                    (o0 == 192 && o1 == 168)
                val isCgnat = o0 == 100 && o1 in 64..127
                val isLinkLocal = o0 == 169 && o1 == 254
                return isPrivate || isCgnat || isLinkLocal
            }
            if (addr is Inet6Address) {
                val raw = addr.address
                val b0 = raw[0].toInt() and 0xFF
                // ULA fc00::/7
                if ((b0 and 0xFE) == 0xFC) return true
                // Link-local fe80::/10 requires an explicit scope ID / interface
                if (addr.isLinkLocalAddress) {
                    return addr.scopeId != 0 || addr.scopedInterface != null
                }
                // Allow global IPv6 only when sharing a local interface /64 prefix
                val localPrefixes = localIpv6Prefixes64()
                return localPrefixes.any { prefix ->
                    (0 until 8).all { idx -> prefix[idx] == raw[idx] }
                }
            }
            return false
        }

        private fun localIpv6Prefixes64(): List<ByteArray> {
            val prefixes = mutableListOf<ByteArray>()
            runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching
                while (ifaces.hasMoreElements()) {
                    val netIf = ifaces.nextElement()
                    if (!netIf.isUp || netIf.isLoopback) continue
                    val addrs = netIf.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val a = addrs.nextElement()
                        if (a is Inet6Address && !a.isLoopbackAddress && !a.isLinkLocalAddress && !a.isAnyLocalAddress) {
                            prefixes.add(a.address.copyOfRange(0, 8))
                        }
                    }
                }
            }
            return prefixes
        }

        /**
         * Selects the best reachable peer address from mDNS candidates (V1-13):
         * 1. Non-loopback, non-link-local IPv4
         * 2. Non-loopback, non-link-local IPv6 (Global / ULA)
         * 3. IPv4 link-local (169.254.x.x)
         * 4. IPv6 link-local (fe80::) preserving scope ID (`%iface`) if present
         */
        fun selectPreferredHostAddress(candidates: List<InetAddress>): String? {
            val nonLoopback = candidates.filterNot {
                it.isLoopbackAddress || it.isAnyLocalAddress || it.isMulticastAddress
            }
            if (nonLoopback.isEmpty()) return null

            fun isCgnatV4(addr: InetAddress): Boolean {
                if (addr !is Inet4Address) return false
                val b = addr.address
                return (b[0].toInt() and 0xFF) == 100 && (b[1].toInt() and 0xFF) in 64..127
            }

            val chosen = nonLoopback.firstOrNull { it is Inet4Address && !it.isLinkLocalAddress && !isCgnatV4(it) }
                ?: nonLoopback.firstOrNull { it is Inet6Address && !it.isLinkLocalAddress }
                ?: nonLoopback.firstOrNull { it is Inet4Address && !it.isLinkLocalAddress }
                ?: nonLoopback.firstOrNull { it is Inet4Address }
                ?: nonLoopback.firstOrNull { it is Inet6Address }
                ?: return null

            return chosen.hostAddress?.takeIf { it != "127.0.0.1" && it != "::1" }
        }

        /** Mendeteksi alamat IPv4 lokal utama perangkat Android pada Wi-Fi / LAN. */
        fun detectLocalIpv4(): String {
            var fallback: String? = null
            runCatching {
                val interfaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching
                while (interfaces.hasMoreElements()) {
                    val netIf = interfaces.nextElement()
                    if (!netIf.isUp || netIf.isLoopback || netIf.isVirtual) continue
                    val addrs = netIf.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val addr = addrs.nextElement()
                        if (addr is Inet4Address && !addr.isLoopbackAddress) {
                            val ip = addr.hostAddress ?: continue
                            if (!addr.isLinkLocalAddress) {
                                // Prioritaskan interface Wi-Fi (wlan*)
                                if (netIf.name.startsWith("wlan", ignoreCase = true)) {
                                    return ip
                                }
                                if (fallback == null) fallback = ip
                            }
                        }
                    }
                }
            }
            return fallback ?: "Unavailable"
        }
    }
}
