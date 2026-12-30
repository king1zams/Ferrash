package com.ferrash.app.settings

import android.content.Context
import android.content.res.Configuration
import android.os.Build
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import com.ferrash.app.R
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.HistoryFilter
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.domain.TransferDirection
import com.ferrash.app.domain.TransferStatus
import java.util.Locale
import java.util.UUID

/** Pilihan mode tema aplikasi (selaras dengan ThemeMode di Ferrash Windows). */
enum class ThemeMode(val label: String) {
    DARK("Gelap"),
    LIGHT("Terang"),
    SYSTEM("Ikuti sistem");

    @StringRes
    fun labelRes(): Int = when (this) {
        DARK -> R.string.theme_dark
        LIGHT -> R.string.theme_light
        SYSTEM -> R.string.theme_system
    }
}

/** Pilihan bahasa antarmuka Ferrash (Bahasa Indonesia sebagai default). */
enum class AppLanguage(val tag: String, val displayName: String) {
    INDONESIAN("in", "Bahasa Indonesia"),
    ENGLISH("en", "English");

    companion object {
        fun fromTag(raw: String?): AppLanguage = when (raw?.trim()?.lowercase(Locale.US)) {
            "en", "english" -> ENGLISH
            else -> INDONESIAN
        }
    }
}

/** Hasil verifikasi identitas TLS peer terhadap daftar Perangkat tepercaya. */
enum class TrustCheckResult {
    TRUSTED,
    UNTRUSTED,
    FINGERPRINT_MISMATCH
}

/**
 * Perangkat tepercaya yang diautentikasi lewat pairing sertifikat TLS 1.3.
 * Tidak pernah mengandalkan nama perangkat atau alamat IP semata.
 */
@Immutable
data class TrustedDevice(
    val deviceId: String,
    val deviceName: String,
    val deviceType: DeviceType,
    val certFingerprint: String
) {
    val shortCode: String
        get() = ProtocolConstants.formatShortFingerprint(certFingerprint)

    /** Memeriksa apakah pengirim yang diautentikasi TLS cocok dengan perangkat tepercaya ini. */
    fun matchesAuthenticated(senderId: String, authenticatedFingerprint: String?): Boolean {
        if (authenticatedFingerprint.isNullOrBlank()) return false
        if (deviceId.isEmpty() || certFingerprint.length != 64 || authenticatedFingerprint.length != 64) {
            return false
        }
        return deviceId == senderId && certFingerprint.equals(authenticatedFingerprint, ignoreCase = true)
    }

    companion object {
        fun isValidFingerprint(fp: String?): Boolean {
            if (fp == null || fp.length != 64) return false
            return fp.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        }

        /** Mengembalikan fingerprint SHA-256 terpin untuk [deviceId] jika termasuk perangkat tepercaya. */
        fun pinnedFingerprintFor(devices: List<TrustedDevice>, deviceId: String): String? {
            return devices.firstOrNull { it.deviceId == deviceId && isValidFingerprint(it.certFingerprint) }
                ?.certFingerprint
        }

        /** Membedakan perangkat tepercaya, belum dipercaya, dan ketidakcocokan sertifikat (anti-MITM). */
        fun verifyIdentity(
            devices: List<TrustedDevice>,
            deviceId: String,
            authenticatedFingerprint: String?
        ): TrustCheckResult {
            val entry = devices.firstOrNull { it.deviceId == deviceId }
                ?: return TrustCheckResult.UNTRUSTED
            return if (entry.matchesAuthenticated(deviceId, authenticatedFingerprint)) {
                TrustCheckResult.TRUSTED
            } else {
                TrustCheckResult.FINGERPRINT_MISMATCH
            }
        }
    }
}

/** Preferensi aplikasi Ferrash Android (ditandai @Immutable untuk optimasi Compose). */
@Immutable
data class AppSettings(
    val deviceId: String = "android-${UUID.randomUUID().toString().take(8)}",
    val deviceName: String = defaultAndroidDeviceName(),
    val port: Int = ProtocolConstants.DEFAULT_PORT,
    val themeMode: ThemeMode = ThemeMode.DARK,
    val language: AppLanguage = AppLanguage.INDONESIAN,
    val discoveryEnabled: Boolean = true,
    val receiveReady: Boolean = true,
    val autoAcceptEnabled: Boolean = false,
    val defaultConflictResolution: ConflictResolution = ConflictResolution.RENAME,
    val receiveFolderLabel: String = "Downloads/Ferrash",
    val receiveFolderTreeUri: String? = null
) {
    companion object {
        /** Membentuk nama bawaan perangkat Android dari model hardware dengan fallback aman. */
        fun defaultAndroidDeviceName(): String {
            val model = Build.MODEL?.trim().orEmpty()
            val manufacturer = Build.MANUFACTURER?.trim().orEmpty()
            val raw = when {
                model.isBlank() -> "Android-Device"
                manufacturer.isNotBlank() && !model.startsWith(manufacturer, ignoreCase = true) ->
                    "${manufacturer.replaceFirstChar { it.uppercase() }} $model"
                else -> model
            }
            return raw.take(40)
        }
    }
}

/** Membuat `Context` terlokalisasi tanpa me-restart Activity agar pergantian bahasa instan & halus. */
fun Context.localizedContextFor(language: AppLanguage): Context {
    val locale = Locale(language.tag)
    val config = Configuration(resources.configuration)
    config.setLocale(locale)
    return createConfigurationContext(config)
}

/** CompositionLocal berisi Context dengan locale aktif pilihan pengguna (ID atau EN). */
val LocalStringsContext = staticCompositionLocalOf<Context> {
    error("LocalStringsContext must be provided at the root of FerrashTheme")
}

/** Membaca Android string resource dari locale aktif pilihan pengguna (tanpa hardcoded string). */
@Composable
fun lStr(@StringRes id: Int): String = LocalStringsContext.current.getString(id)

/** Membaca Android string resource berparameter dari locale aktif pilihan pengguna. */
@Composable
fun lStr(@StringRes id: Int, vararg args: Any): String = LocalStringsContext.current.getString(id, *args)

@StringRes
fun DeviceType.labelRes(): Int = when (this) {
    DeviceType.WINDOWS -> R.string.device_type_windows
    DeviceType.ANDROID -> R.string.device_type_android
    DeviceType.OTHER -> R.string.device_type_other
}

@StringRes
fun ConnectionStatus.labelRes(): Int = when (this) {
    ConnectionStatus.DISCOVERED -> R.string.conn_status_discovered
    ConnectionStatus.CONNECTING -> R.string.conn_status_connecting
    ConnectionStatus.CONNECTED -> R.string.conn_status_connected
    ConnectionStatus.DISCONNECTED -> R.string.conn_status_disconnected
}

@StringRes
fun TransferStatus.labelRes(direction: TransferDirection? = null): Int = when (this) {
    TransferStatus.WAITING -> R.string.transfer_status_waiting
    TransferStatus.CONNECTING -> if (direction == TransferDirection.RECEIVED) {
        R.string.transfer_status_preparing_receive
    } else {
        R.string.transfer_status_preparing_send
    }
    TransferStatus.TRANSFERRING -> if (direction == TransferDirection.RECEIVED) {
        R.string.transfer_status_receiving
    } else {
        R.string.transfer_status_sending
    }
    TransferStatus.PAUSED -> R.string.transfer_status_paused
    TransferStatus.INTERRUPTED -> R.string.transfer_status_interrupted
    TransferStatus.RESUMING -> R.string.transfer_status_resuming
    TransferStatus.VERIFYING -> R.string.transfer_status_verifying
    TransferStatus.COMPLETED -> R.string.transfer_status_completed
    TransferStatus.FAILED -> R.string.transfer_status_failed
    TransferStatus.CANCELLED -> R.string.transfer_status_cancelled
}

@StringRes
fun TransferDirection.labelRes(): Int = when (this) {
    TransferDirection.SENT -> R.string.direction_sent
    TransferDirection.RECEIVED -> R.string.direction_received
}

@StringRes
fun HistoryFilter.labelRes(): Int = when (this) {
    HistoryFilter.ALL -> R.string.filter_all
    HistoryFilter.SENT -> R.string.filter_sent
    HistoryFilter.RECEIVED -> R.string.filter_received
    HistoryFilter.FAILED -> R.string.filter_failed
}

@StringRes
fun ConflictResolution.labelRes(): Int = when (this) {
    ConflictResolution.RENAME -> R.string.conflict_rename_label
    ConflictResolution.REPLACE -> R.string.conflict_replace_label
    ConflictResolution.CANCEL -> R.string.conflict_cancel_label
}

@StringRes
fun ConflictResolution.descriptionRes(): Int = when (this) {
    ConflictResolution.RENAME -> R.string.conflict_rename_desc
    ConflictResolution.REPLACE -> R.string.conflict_replace_desc
    ConflictResolution.CANCEL -> R.string.conflict_cancel_desc
}
