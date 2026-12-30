package com.ferrash.app.domain

import androidx.compose.runtime.Immutable

/**
 * Jenis perangkat yang terdeteksi di jaringan lokal.
 * Nilai [protocolValue] disamakan dengan TXT record `dtype` & JSON `device_type` di Ferrash Windows.
 */
enum class DeviceType(
    val label: String,
    val protocolValue: String
) {
    WINDOWS("Windows", "windows"),
    ANDROID("Android", "android"),
    OTHER("Perangkat lain", "other");

    companion object {
        fun fromProtocolValue(raw: String?): DeviceType {
            return when (raw?.trim()?.lowercase()) {
                "windows", "win" -> WINDOWS
                "android" -> ANDROID
                else -> OTHER
            }
        }
    }
}

/** Status koneksi perangkat pada jaringan lokal. */
enum class ConnectionStatus(val label: String) {
    DISCOVERED("Tersedia"),
    CONNECTING("Menghubungkan"),
    CONNECTED("Terhubung"),
    DISCONNECTED("Terputus")
}

/** Representasi satu perangkat Ferrash (baik perangkat ini maupun perangkat sekitar). */
@Immutable
data class Device(
    val id: String,
    val name: String,
    val deviceType: DeviceType,
    val ipAddress: String,
    val candidateIps: List<String> = emptyList(),
    val port: Int = ProtocolConstants.DEFAULT_PORT,
    val protocolVersion: String = ProtocolConstants.PROTOCOL_VERSION,
    val status: ConnectionStatus = ConnectionStatus.DISCOVERED,
    val isManual: Boolean = false,
    val mdnsServiceName: String? = null,
    val certFingerprint: String? = null,
    val lastError: String? = null,
    val receiveReady: Boolean = true
) {
    val endpoint: String
        get() = "$ipAddress:$port"

    val shortFingerprint: String
        get() = ProtocolConstants.formatShortFingerprint(certFingerprint)

    fun allCandidateIps(): List<String> {
        val out = mutableListOf<String>()
        if (ipAddress.isNotBlank()) out.add(ipAddress)
        for (ip in candidateIps) {
            if (ip.isNotBlank() && ip !in out) out.add(ip)
        }
        return out
    }
}
