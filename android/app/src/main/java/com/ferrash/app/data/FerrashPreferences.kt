package com.ferrash.app.data

import android.content.Context
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.settings.AppLanguage
import com.ferrash.app.settings.AppSettings
import com.ferrash.app.settings.ThemeMode
import com.ferrash.app.settings.TrustedDevice
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * Penyimpanan preferensi persisten (`SharedPreferences`) untuk Ferrash Android.
 * Menyimpan identitas perangkat stabil (`device_id`), bahasa, tema, status Auto Accept,
 * dan daftar Perangkat tepercaya lintas restart aplikasi.
 */
class FerrashPreferences(context: Context) {

    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadSettings(): AppSettings {
        var deviceId = prefs.getString(KEY_DEVICE_ID, null)?.trim().orEmpty()
        if (deviceId.isEmpty()) {
            deviceId = "android-${UUID.randomUUID().toString().take(8)}"
            // commit() sinkron agar device_id pasti tersimpan sebelum sertifikat TLS dibuat.
            prefs.edit().putString(KEY_DEVICE_ID, deviceId).commit()
        }

        val defaultName = AppSettings.defaultAndroidDeviceName()
        val deviceName = prefs.getString(KEY_DEVICE_NAME, null)?.trim()
            ?.takeIf { it.isNotEmpty() } ?: defaultName

        val rawPort = prefs.getInt(KEY_PORT, ProtocolConstants.DEFAULT_PORT)
        val port = if (ProtocolConstants.isValidPort(rawPort)) rawPort else ProtocolConstants.DEFAULT_PORT

        val themeMode = runCatching {
            ThemeMode.valueOf(prefs.getString(KEY_THEME, ThemeMode.DARK.name) ?: ThemeMode.DARK.name)
        }.getOrDefault(ThemeMode.DARK)

        val language = AppLanguage.fromTag(prefs.getString(KEY_LANGUAGE, AppLanguage.INDONESIAN.tag))

        val conflict = runCatching {
            ConflictResolution.valueOf(
                prefs.getString(KEY_CONFLICT, ConflictResolution.RENAME.name) ?: ConflictResolution.RENAME.name
            )
        }.getOrDefault(ConflictResolution.RENAME)

        return AppSettings(
            deviceId = deviceId,
            deviceName = deviceName,
            port = port,
            themeMode = themeMode,
            language = language,
            discoveryEnabled = prefs.getBoolean(KEY_DISCOVERY_ENABLED, true),
            receiveReady = prefs.getBoolean(KEY_RECEIVE_READY, true),
            autoAcceptEnabled = prefs.getBoolean(KEY_AUTO_ACCEPT, false),
            defaultConflictResolution = conflict,
            receiveFolderLabel = prefs.getString(KEY_FOLDER_LABEL, "Downloads/Ferrash") ?: "Downloads/Ferrash",
            receiveFolderTreeUri = prefs.getString(KEY_FOLDER_URI, null)
        )
    }

    fun saveSettings(settings: AppSettings) {
        prefs.edit()
            .putString(KEY_DEVICE_ID, settings.deviceId)
            .putString(KEY_DEVICE_NAME, settings.deviceName)
            .putInt(KEY_PORT, settings.port)
            .putString(KEY_THEME, settings.themeMode.name)
            .putString(KEY_LANGUAGE, settings.language.tag)
            .putBoolean(KEY_DISCOVERY_ENABLED, settings.discoveryEnabled)
            .putBoolean(KEY_RECEIVE_READY, settings.receiveReady)
            .putBoolean(KEY_AUTO_ACCEPT, settings.autoAcceptEnabled)
            .putString(KEY_CONFLICT, settings.defaultConflictResolution.name)
            .putString(KEY_FOLDER_LABEL, settings.receiveFolderLabel)
            .putString(KEY_FOLDER_URI, settings.receiveFolderTreeUri)
            .apply()
    }

    fun loadTrustedDevices(): List<TrustedDevice> {
        val raw = prefs.getString(KEY_TRUSTED_DEVICES, null) ?: return emptyList()
        return decodeTrustedDevices(raw)
    }

    fun saveTrustedDevices(devices: List<TrustedDevice>) {
        prefs.edit()
            .putString(KEY_TRUSTED_DEVICES, encodeTrustedDevices(devices))
            .apply()
    }

    companion object {
        private const val PREFS_NAME = "ferrash_settings_v1"
        private const val KEY_DEVICE_ID = "device_id"
        private const val KEY_DEVICE_NAME = "device_name"
        private const val KEY_PORT = "port"
        private const val KEY_THEME = "theme_mode"
        private const val KEY_LANGUAGE = "language"
        private const val KEY_DISCOVERY_ENABLED = "discovery_enabled"
        private const val KEY_RECEIVE_READY = "receive_ready"
        private const val KEY_AUTO_ACCEPT = "auto_accept_enabled"
        private const val KEY_CONFLICT = "default_conflict"
        private const val KEY_FOLDER_LABEL = "folder_label"
        private const val KEY_FOLDER_URI = "folder_tree_uri"
        private const val KEY_TRUSTED_DEVICES = "trusted_devices_json"

        /** Serialisasi daftar Perangkat tepercaya ke JSON (juga diuji langsung pada JVM unit test). */
        fun encodeTrustedDevices(devices: List<TrustedDevice>): String {
            val arr = JSONArray()
            for (d in devices) {
                if (d.deviceId.isBlank() || !TrustedDevice.isValidFingerprint(d.certFingerprint)) continue
                arr.put(
                    JSONObject().apply {
                        put("device_id", d.deviceId)
                        put("device_name", d.deviceName)
                        put("device_type", d.deviceType.protocolValue)
                        put("cert_fingerprint", d.certFingerprint)
                    }
                )
            }
            return arr.toString()
        }

        /** Deserialisasi daftar Perangkat tepercaya dari JSON dengan validasi keamanan ketat. */
        fun decodeTrustedDevices(rawJson: String): List<TrustedDevice> {
            return runCatching {
                val arr = JSONArray(rawJson)
                val list = ArrayList<TrustedDevice>(arr.length())
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val id = obj.optString("device_id", "").trim()
                    val name = obj.optString("device_name", "").trim()
                    val fp = obj.optString("cert_fingerprint", "").trim()
                    if (id.isEmpty() || !TrustedDevice.isValidFingerprint(fp)) continue
                    list.add(
                        TrustedDevice(
                            deviceId = id,
                            deviceName = name.ifEmpty { id },
                            deviceType = DeviceType.fromProtocolValue(obj.optString("device_type")),
                            certFingerprint = fp
                        )
                    )
                }
                list
            }.getOrDefault(emptyList())
        }
    }
}
