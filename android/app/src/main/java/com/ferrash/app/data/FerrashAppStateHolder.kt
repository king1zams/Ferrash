package com.ferrash.app.data

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.util.Log
import androidx.annotation.StringRes
import androidx.compose.runtime.Immutable
import androidx.documentfile.provider.DocumentFile
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.ferrash.app.R
import com.ferrash.app.discovery.DiscoveryEvent
import com.ferrash.app.discovery.MdnsDiscoveryManager
import com.ferrash.app.domain.ActiveTransfer
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.Device
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.HistoryFilter
import com.ferrash.app.domain.IncomingTransferRequest
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.domain.SelectedFile
import com.ferrash.app.domain.TransferDirection
import com.ferrash.app.domain.TransferRecord
import com.ferrash.app.domain.TransferStatus
import com.ferrash.app.network.ConnectionEvent
import com.ferrash.app.network.FerrashConnection
import com.ferrash.app.network.FerrashErrorCode
import com.ferrash.app.network.FerrashProtocol
import com.ferrash.app.network.FerrashTls
import com.ferrash.app.network.FerrashTlsServer
import com.ferrash.app.network.IdentityStorageException
import com.ferrash.app.network.LocalIdentity
import com.ferrash.app.network.PairingPayload
import com.ferrash.app.network.TlsIdentity
import com.ferrash.app.network.TransferCancelHandle
import com.ferrash.app.settings.AppLanguage
import com.ferrash.app.settings.AppSettings
import com.ferrash.app.network.ConnectionDiagnostic
import com.ferrash.app.network.ConnectionDiagnostics
import com.ferrash.app.network.DiagnosticErrorCode
import com.ferrash.app.network.TechnicalDiagnosticDetails
import com.ferrash.app.settings.ThemeMode
import com.ferrash.app.settings.TrustCheckResult
import com.ferrash.app.settings.TrustedDevice
import com.ferrash.app.settings.labelRes
import com.ferrash.app.settings.localizedContextFor
import com.ferrash.app.transfer.AndroidTransferStorage
import com.ferrash.app.transfer.ClientResumeHandleV2
import com.ferrash.app.transfer.CompositeCancelRegistry
import com.ferrash.app.transfer.ConnectionLimits
import com.ferrash.app.transfer.IncomingApproval
import com.ferrash.app.transfer.IncomingOfferHandle
import com.ferrash.app.transfer.LocalFileSource
import com.ferrash.app.transfer.OutboundResumeStatus
import com.ferrash.app.transfer.OutboundResumeStore
import com.ferrash.app.transfer.PersistedOutboundFile
import com.ferrash.app.transfer.ReceivePolicy
import com.ferrash.app.transfer.ResumeStore
import com.ferrash.app.transfer.SafFileSource
import com.ferrash.app.transfer.SendTransferRequest
import com.ferrash.app.transfer.TransferEvent
import com.ferrash.app.transfer.TransferFileSource
import com.ferrash.app.transfer.TransferForegroundService
import com.ferrash.app.transfer.TransferNotificationBridge
import com.ferrash.app.transfer.TransferSender
import com.ferrash.app.transfer.V2TransferEngine
import com.ferrash.app.transfer.V2TransferState
import com.ferrash.app.network.FileEntryV2
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

private const val BANNER_AUTO_DISMISS_MS = 4_000L

/** State minimal untuk kerangka navigasi (badge + banner). */
@Immutable
data class ShellUiState(
    val incomingRequestCount: Int = 0,
    val activeTransferCount: Int = 0,
    val bannerMessage: String? = null,
    val hasDiagnosticError: Boolean = false,
    val showDiagnosticsDialog: Boolean = false,
    val diagnosticsRunning: Boolean = false,
    val lastDiagnostic: ConnectionDiagnostic? = null,
    val diagnosticsTargetLabel: String = "",
    val language: AppLanguage = AppLanguage.INDONESIAN
)

/** State khusus halaman Beranda (terisolasi dari update input layar lain). */
@Immutable
data class HomeUiState(
    val deviceName: String = "",
    val localIpAddress: String = "",
    val listenPort: Int = ProtocolConstants.DEFAULT_PORT,
    val localShortCode: String = "-",
    val listenerActive: Boolean = false,
    val receiveReady: Boolean = true,
    val isScanning: Boolean = false,
    val discoveryStatusText: String = "",
    val nearbyDevices: List<Device> = emptyList(),
    val trustedDeviceIds: Set<String> = emptySet(),
    val selectedTargetDeviceId: String? = null,
    val firstActiveTransfer: ActiveTransfer? = null,
    val activeTransferCount: Int = 0,
    val recentHistory: List<TransferRecord> = emptyList()
)

/** State khusus halaman Kirim. */
@Immutable
data class SendUiState(
    val selectedFiles: List<SelectedFile> = emptyList(),
    val totalSelectedBytes: Long = 0L,
    val nearbyDevices: List<Device> = emptyList(),
    val trustedDeviceIds: Set<String> = emptySet(),
    val selectedTargetDeviceId: String? = null,
    val defaultPort: Int = ProtocolConstants.DEFAULT_PORT
)

/** State khusus halaman Terima. */
@Immutable
data class ReceiveUiState(
    val deviceName: String = "",
    val localIpAddress: String = "",
    val listenPort: Int = ProtocolConstants.DEFAULT_PORT,
    val localShortCode: String = "-",
    val receiveReady: Boolean = true,
    val autoAcceptEnabled: Boolean = false,
    val receiveFolderLabel: String = "Downloads/Ferrash",
    val incomingRequests: List<IncomingTransferRequest> = emptyList()
)

/** State khusus halaman Aktivitas. */
@Immutable
data class ActivityUiState(
    val activeTransfers: List<ActiveTransfer> = emptyList()
)

/** State khusus halaman Riwayat (hasil filter dihitung sekali saat state berubah). */
@Immutable
data class HistoryUiState(
    val allCount: Int = 0,
    val filteredRecords: List<TransferRecord> = emptyList(),
    val filter: HistoryFilter = HistoryFilter.ALL,
    val query: String = ""
)

/** State khusus halaman Pengaturan. */
@Immutable
data class SettingsUiState(
    val settings: AppSettings = AppSettings(),
    val listenerActive: Boolean = false,
    val localShortCode: String = "-",
    val localCertFingerprint: String = "",
    val localPairingUri: String = "",
    val trustedDevices: List<TrustedDevice> = emptyList(),
    val trustableDevices: List<Device> = emptyList(),
    val identityStorageWarning: String? = null,
    val identityNeedsRecovery: Boolean = false,
    val hasLegacyPlaintextCoexisting: Boolean = false
)

private data class InternalAppState(
    val settings: AppSettings = AppSettings(),
    val trustedDevices: List<TrustedDevice> = emptyList(),
    val localIpAddress: String = "",
    val localShortCode: String = "-",
    val localCertFingerprint: String = "",
    val identityStorageWarning: String? = null,
    val identityNeedsRecovery: Boolean = false,
    val hasLegacyPlaintextCoexisting: Boolean = false,
    val listenerActive: Boolean = false,
    val isScanning: Boolean = false,
    val discoveryStatusText: String = "",
    val nearbyDevices: List<Device> = emptyList(),
    val selectedTargetDeviceId: String? = null,
    val selectedFiles: List<SelectedFile> = emptyList(),
    val incomingRequests: List<IncomingTransferRequest> = emptyList(),
    val activeTransfers: List<ActiveTransfer> = emptyList(),
    val transferHistory: List<TransferRecord> = emptyList(),
    val historyFilter: HistoryFilter = HistoryFilter.ALL,
    val historyQuery: String = "",
    val statusBannerMessage: String? = null,
    val lastDiagnostic: ConnectionDiagnostic? = null,
    val showDiagnosticsDialog: Boolean = false,
    val diagnosticsRunning: Boolean = false,
    val diagnosticsTargetId: String? = null
)

/**
 * Application state holder for Ferrash Android.
 * Persisted TLS identity, mDNS discovery, TLS listener, SAF file reads, and 64 KB streaming
 * transfers run on `Dispatchers.IO`; screens observe isolated `@Immutable` StateFlows.
 */
class FerrashViewModel(application: Application) : AndroidViewModel(application) {

    private val appContext = application.applicationContext
    private val preferences = FerrashPreferences(appContext)
    private val initialSettings = preferences.loadSettings()
    private val initialTrusted = preferences.loadTrustedDevices()

    @Volatile
    private var localizedCtx: Context = appContext.localizedContextFor(initialSettings.language)

    private val _state = MutableStateFlow(
        InternalAppState(
            settings = initialSettings,
            trustedDevices = initialTrusted,
            localIpAddress = localizedCtx.getString(R.string.detecting_network),
            discoveryStatusText = if (initialSettings.discoveryEnabled) {
                localizedCtx.getString(R.string.discovery_scanning)
            } else {
                localizedCtx.getString(R.string.discovery_off)
            }
        )
    )

    private val pendingOfferHandles = ConcurrentHashMap<String, IncomingOfferHandle>()
    private val cancelRegistry = ConcurrentHashMap<String, TransferCancelHandle>()
    private val compositeCancelRegistry = CompositeCancelRegistry()
    private val connectionLimits = ConnectionLimits()
    private val resumeStore = ResumeStore(File(appContext.noBackupFilesDir, "ferrash_resume"))
    private val outboundResumeStore = OutboundResumeStore(File(appContext.noBackupFilesDir, "ferrash_resume"))
    private val activeResumeIds = ConcurrentHashMap.newKeySet<String>()

    @Volatile
    private var tlsIdentity: TlsIdentity? = null

    private val destinationStorage = AndroidTransferStorage(
        context = appContext,
        customTreeUriProvider = { _state.value.settings.receiveFolderTreeUri?.let(Uri::parse) }
    )

    private fun currentReceivePolicy(): ReceivePolicy {
        val s = _state.value
        return ReceivePolicy(
            receiveReady = s.settings.receiveReady,
            autoAcceptEnabled = s.settings.autoAcceptEnabled,
            defaultConflictResolution = s.settings.defaultConflictResolution,
            trustedDevices = s.trustedDevices
        )
    }

    private val tlsServer = FerrashTlsServer(
        scope = viewModelScope,
        identityProvider = { currentLocalIdentity() },
        storageProvider = { destinationStorage },
        cancelRegistry = cancelRegistry,
        onConnectionEvent = ::handleConnectionEvent,
        onTransferEvent = ::handleTransferEvent,
        policyProvider = { currentReceivePolicy() },
        limits = connectionLimits,
        compositeCancelRegistry = compositeCancelRegistry,
        resumeStore = resumeStore,
        onAutoAccepted = { senderName, summaryName ->
            TransferForegroundService.updateProgress(
                context = appContext,
                title = str(R.string.notif_auto_receiving_from, senderName),
                detail = summaryName,
                progressPercent = 0
            )
            _state.update { s ->
                s.copy(statusBannerMessage = str(R.string.auto_accepted_banner, senderName, summaryName))
            }
        },
        onFingerprintMismatch = { senderName ->
            _state.update { s ->
                s.copy(statusBannerMessage = str(R.string.err_fingerprint_mismatch, senderName))
            }
        }
    )

    private val mdnsDiscovery = MdnsDiscoveryManager(
        context = appContext,
        scope = viewModelScope,
        onEvent = ::handleDiscoveryEvent
    )

    private fun str(@StringRes resId: Int, vararg args: Any): String =
        if (args.isEmpty()) localizedCtx.getString(resId) else localizedCtx.getString(resId, *args)

    // PER-SCREEN STATE FLOWS (Minimal recomposition untuk 60-120 fps scrolling)

    val themeMode: StateFlow<ThemeMode> = _state
        .map { it.settings.themeMode }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, initialSettings.themeMode)

    val language: StateFlow<AppLanguage> = _state
        .map { it.settings.language }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, initialSettings.language)

    val shellState: StateFlow<ShellUiState> = _state
        .map { s ->
            val targetDev = s.diagnosticsTargetId?.let { id -> s.nearbyDevices.find { it.id == id } }
                ?: s.selectedTargetDeviceId?.let { id -> s.nearbyDevices.find { it.id == id } }
                ?: s.nearbyDevices.firstOrNull()
            val targetLabel = s.lastDiagnostic?.let { d ->
                d.deviceName ?: d.technical.destinationIp?.let { ip -> "$ip:${d.technical.destinationPort ?: s.settings.port}" }
            } ?: targetDev?.let { "${it.name} (${it.endpoint})" }
                ?: if (s.settings.language == AppLanguage.INDONESIAN) "Jaringan Lokal" else "Local Network"
            ShellUiState(
                incomingRequestCount = s.incomingRequests.size,
                activeTransferCount = s.activeTransfers.count { it.status.isActive || it.status.isInterrupted },
                bannerMessage = s.statusBannerMessage,
                hasDiagnosticError = s.lastDiagnostic?.let { !it.isSuccess } == true,
                showDiagnosticsDialog = s.showDiagnosticsDialog,
                diagnosticsRunning = s.diagnosticsRunning,
                lastDiagnostic = s.lastDiagnostic?.relocalized(s.settings.language),
                diagnosticsTargetLabel = targetLabel,
                language = s.settings.language
            )
        }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.Eagerly, ShellUiState())

    val homeState: StateFlow<HomeUiState> = _state
        .map { s ->
            val trustedIds = s.nearbyDevices
                .filter { dev -> s.trustedDevices.any { it.matchesAuthenticated(dev.id, dev.certFingerprint) } }
                .map { it.id }
                .toSet()
            HomeUiState(
                deviceName = s.settings.deviceName,
                localIpAddress = s.localIpAddress,
                listenPort = s.settings.port,
                localShortCode = s.localShortCode,
                listenerActive = s.listenerActive,
                receiveReady = s.settings.receiveReady,
                isScanning = s.isScanning,
                discoveryStatusText = s.discoveryStatusText,
                nearbyDevices = s.nearbyDevices,
                trustedDeviceIds = trustedIds,
                selectedTargetDeviceId = s.selectedTargetDeviceId,
                firstActiveTransfer = s.activeTransfers.firstOrNull(),
                activeTransferCount = s.activeTransfers.size,
                recentHistory = s.transferHistory.take(3)
            )
        }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), HomeUiState())

    val sendState: StateFlow<SendUiState> = _state
        .map { s ->
            val trustedIds = s.nearbyDevices
                .filter { dev -> s.trustedDevices.any { it.matchesAuthenticated(dev.id, dev.certFingerprint) } }
                .map { it.id }
                .toSet()
            SendUiState(
                selectedFiles = s.selectedFiles,
                totalSelectedBytes = s.selectedFiles.sumOf { it.sizeBytes },
                nearbyDevices = s.nearbyDevices,
                trustedDeviceIds = trustedIds,
                selectedTargetDeviceId = s.selectedTargetDeviceId,
                defaultPort = s.settings.port
            )
        }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), SendUiState())

    val receiveState: StateFlow<ReceiveUiState> = _state
        .map { s ->
            ReceiveUiState(
                deviceName = s.settings.deviceName,
                localIpAddress = s.localIpAddress,
                listenPort = s.settings.port,
                localShortCode = s.localShortCode,
                receiveReady = s.settings.receiveReady,
                autoAcceptEnabled = s.settings.autoAcceptEnabled,
                receiveFolderLabel = s.settings.receiveFolderLabel,
                incomingRequests = s.incomingRequests
            )
        }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), ReceiveUiState())

    val activityState: StateFlow<ActivityUiState> = _state
        .map { s -> ActivityUiState(activeTransfers = s.activeTransfers) }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), ActivityUiState())

    val historyState: StateFlow<HistoryUiState> = _state
        .map { s ->
            val q = s.historyQuery.trim().lowercase(Locale.US)
            val filtered = s.transferHistory.filter { record ->
                s.historyFilter.matches(record) && (
                    q.isEmpty() ||
                        record.fileName.lowercase(Locale.US).contains(q) ||
                        record.peerName.lowercase(Locale.US).contains(q)
                    )
            }
            HistoryUiState(
                allCount = s.transferHistory.size,
                filteredRecords = filtered,
                filter = s.historyFilter,
                query = s.historyQuery
            )
        }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), HistoryUiState())

    val settingsState: StateFlow<SettingsUiState> = _state
        .map { s ->
            val trustable = s.nearbyDevices.filter { dev ->
                TrustedDevice.isValidFingerprint(dev.certFingerprint) &&
                    s.trustedDevices.none { it.matchesAuthenticated(dev.id, dev.certFingerprint) }
            }
            val pairingUri = if (TrustedDevice.isValidFingerprint(s.localCertFingerprint)) {
                PairingPayload(
                    deviceId = s.settings.deviceId,
                    deviceName = s.settings.deviceName,
                    deviceType = DeviceType.ANDROID,
                    certFingerprint = s.localCertFingerprint,
                    ip = s.localIpAddress.takeIf { it.isNotBlank() },
                    port = s.settings.port
                ).toUri()
            } else {
                ""
            }
            SettingsUiState(
                settings = s.settings,
                listenerActive = s.listenerActive,
                localShortCode = s.localShortCode,
                localCertFingerprint = s.localCertFingerprint,
                localPairingUri = pairingUri,
                trustedDevices = s.trustedDevices,
                trustableDevices = trustable,
                identityStorageWarning = s.identityStorageWarning,
                identityNeedsRecovery = s.identityNeedsRecovery,
                hasLegacyPlaintextCoexisting = s.hasLegacyPlaintextCoexisting
            )
        }
        .distinctUntilChanged()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), SettingsUiState())

    init {
        TransferNotificationBridge.onPause = ::pauseActiveTransfer
        TransferNotificationBridge.onResume = ::resumeInterruptedTransfer
        TransferNotificationBridge.onCancel = ::cancelActiveTransfer
        startNetworkingStack()
        observeBannerAutoDismiss()
    }

    /** Memuat/membuat identitas TLS 1.3 persisten, listener, dan mDNS discovery di Dispatchers.IO. */
    private fun startNetworkingStack() {
        viewModelScope.launch(Dispatchers.IO) {
            val ip = MdnsDiscoveryManager.detectLocalIpv4()
            val settings = _state.value.settings
            val keyStoreFile = File(appContext.filesDir, "ferrash_identity.p12")

            var migrationWarning: String? = null
            val identity = try {
                FerrashTls.loadOrGenerateIdentity(
                    deviceId = settings.deviceId,
                    keyStoreFile = keyStoreFile,
                    onLegacyMigrationWarning = {
                        migrationWarning = str(R.string.warn_identity_plaintext_migration)
                    }
                )
            } catch (e: IdentityStorageException.KeystoreUnavailable) {
                Log.e("Ferrash", "AndroidKeyStore unavailable; refusing plaintext identity fallback", e)
                val msg = str(R.string.err_identity_keystore_unavailable)
                _state.update {
                    it.copy(
                        localIpAddress = ip,
                        localShortCode = "-",
                        identityStorageWarning = msg,
                        identityNeedsRecovery = true,
                        discoveryStatusText = str(R.string.err_init_connection),
                        statusBannerMessage = msg
                    )
                }
                return@launch
            } catch (e: IdentityStorageException) {
                Log.e("Ferrash", "Persistent TLS identity error (refusing silent overwrite)", e)
                val msg = str(R.string.err_identity_corrupted)
                _state.update {
                    it.copy(
                        localIpAddress = ip,
                        localShortCode = "-",
                        identityStorageWarning = msg,
                        identityNeedsRecovery = true,
                        discoveryStatusText = str(R.string.err_init_connection),
                        statusBannerMessage = msg
                    )
                }
                return@launch
            } catch (e: Exception) {
                Log.e("Ferrash", "Failed to initialize TLS identity", e)
                val msg = str(R.string.err_identity_corrupted)
                _state.update {
                    it.copy(
                        localIpAddress = ip,
                        localShortCode = "-",
                        identityStorageWarning = msg,
                        identityNeedsRecovery = true,
                        discoveryStatusText = str(R.string.err_init_connection),
                        statusBannerMessage = msg
                    )
                }
                return@launch
            }

            tlsIdentity = identity
            val recoveredTransfers = outboundResumeStore.loadRecoveredSessions().map { rec ->
                val completedCount = rec.files.count { it.completed }
                ActiveTransfer(
                    transferId = rec.transferId,
                    direction = TransferDirection.SENT,
                    fileName = rec.summaryName(),
                    currentFileIndex = (completedCount + 1).coerceAtMost(rec.files.size.coerceAtLeast(1)),
                    totalFiles = rec.files.size.coerceAtLeast(1),
                    peerName = rec.targetName,
                    totalBytes = rec.totalBytes,
                    transferredBytes = rec.transferredBytes,
                    speedMbPerSec = 0f,
                    etaSeconds = null,
                    status = TransferStatus.INTERRUPTED,
                    detailMessage = rec.lastError ?: str(R.string.progress_interrupted),
                    canResume = true
                )
            }
            val coexist = FerrashTls.hasLegacyPlaintextCoexisting(keyStoreFile)
            val effectiveWarning = when {
                coexist -> str(R.string.warn_identity_plaintext_coexist)
                migrationWarning != null -> migrationWarning
                else -> null
            }
            // Show recovery Reset button when migration failed (legacy .p12 without .enc),
            // and show safe delete-plaintext action when verified .enc coexists with .p12 (R4).
            val needsRecoveryForMigration = !coexist && migrationWarning != null
            _state.update {
                val existingIds = it.activeTransfers.mapTo(HashSet()) { a -> a.transferId }
                val mergedTransfers = it.activeTransfers + recoveredTransfers.filterNot { r -> r.transferId in existingIds }
                it.copy(
                    localIpAddress = ip,
                    localCertFingerprint = identity.fingerprintHex,
                    localShortCode = identity.shortCode,
                    identityStorageWarning = effectiveWarning,
                    identityNeedsRecovery = needsRecoveryForMigration,
                    hasLegacyPlaintextCoexisting = coexist,
                    statusBannerMessage = effectiveWarning ?: it.statusBannerMessage,
                    activeTransfers = mergedTransfers
                )
            }

            tlsServer.start(identity, settings.port)
            if (settings.discoveryEnabled) {
                mdnsDiscovery.start(currentLocalIdentity())
            } else {
                _state.update { it.copy(discoveryStatusText = str(R.string.discovery_off)) }
            }
        }
    }

    /** Pemulihan eksplisit identitas TLS atas permintaan pengguna (membuat cadangan `.bak` & merestart stack). */
    fun resetIdentityStorage() {
        viewModelScope.launch(Dispatchers.IO) {
            val settings = _state.value.settings
            val keyStoreFile = File(appContext.filesDir, "ferrash_identity.p12")
            try {
                val fresh = FerrashTls.resetAndRegenerateIdentity(settings.deviceId, keyStoreFile)
                tlsIdentity = fresh
                _state.update {
                    it.copy(
                        localCertFingerprint = fresh.fingerprintHex,
                        localShortCode = fresh.shortCode,
                        identityStorageWarning = null,
                        identityNeedsRecovery = false,
                        hasLegacyPlaintextCoexisting = false,
                        statusBannerMessage = str(R.string.identity_reset_success)
                    )
                }
                tlsServer.start(fresh, settings.port)
                if (settings.discoveryEnabled) {
                    mdnsDiscovery.start(currentLocalIdentity())
                }
            } catch (e: IdentityStorageException.KeystoreUnavailable) {
                Log.e("Ferrash", "Identity reset failed: AndroidKeyStore unavailable", e)
                val msg = str(R.string.err_identity_keystore_unavailable)
                _state.update {
                    it.copy(
                        identityStorageWarning = msg,
                        identityNeedsRecovery = true,
                        statusBannerMessage = msg
                    )
                }
            } catch (e: Exception) {
                Log.e("Ferrash", "Identity reset failed", e)
                val msg = str(R.string.err_identity_corrupted)
                _state.update {
                    it.copy(
                        identityStorageWarning = msg,
                        identityNeedsRecovery = true,
                        statusBannerMessage = msg
                    )
                }
            }
        }
    }

    /** Menghapus file plaintext `.p12` lama HANYA setelah `.enc` terverifikasi dapat dimuat (R4). */
    fun removeLegacyPlaintextIdentity() {
        viewModelScope.launch(Dispatchers.IO) {
            val keyStoreFile = File(appContext.filesDir, "ferrash_identity.p12")
            try {
                val removed = FerrashTls.deleteLegacyPlaintextAfterVerifyingEncrypted(keyStoreFile)
                if (removed) {
                    _state.update {
                        it.copy(
                            identityStorageWarning = null,
                            hasLegacyPlaintextCoexisting = false,
                            statusBannerMessage = str(R.string.legacy_plaintext_deleted_success)
                        )
                    }
                } else {
                    val msg = str(R.string.err_legacy_plaintext_delete_failed)
                    _state.update {
                        it.copy(
                            identityStorageWarning = str(R.string.warn_identity_plaintext_coexist),
                            hasLegacyPlaintextCoexisting = true,
                            statusBannerMessage = msg
                        )
                    }
                }
            } catch (e: Exception) {
                Log.e("Ferrash", "Refused to delete legacy plaintext identity before verifying .enc", e)
                val msg = str(R.string.err_legacy_plaintext_delete_failed)
                _state.update {
                    it.copy(
                        identityStorageWarning = str(R.string.warn_identity_plaintext_coexist),
                        hasLegacyPlaintextCoexisting = FerrashTls.hasLegacyPlaintextCoexisting(keyStoreFile),
                        statusBannerMessage = msg
                    )
                }
            }
        }
    }

    private fun observeBannerAutoDismiss() {
        viewModelScope.launch {
            _state.map { it.statusBannerMessage }
                .distinctUntilChanged()
                .collectLatest { message ->
                    if (message != null) {
                        delay(BANNER_AUTO_DISMISS_MS)
                        _state.update { s ->
                            if (s.statusBannerMessage == message) s.copy(statusBannerMessage = null) else s
                        }
                    }
                }
        }
    }

    private fun persistSettingsAsync(settings: AppSettings) {
        viewModelScope.launch(Dispatchers.IO) {
            preferences.saveSettings(settings)
        }
    }

    private fun persistTrustedAsync(list: List<TrustedDevice>) {
        viewModelScope.launch(Dispatchers.IO) {
            preferences.saveTrustedDevices(list)
        }
    }

    private fun currentLocalIdentity(): LocalIdentity {
        val s = _state.value
        return LocalIdentity(
            deviceId = s.settings.deviceId,
            deviceName = s.settings.deviceName,
            deviceType = DeviceType.ANDROID,
            listenPort = s.settings.port,
            certFingerprint = s.localCertFingerprint,
            receiveReady = s.settings.receiveReady
        )
    }

    // DISCOVERY & MANUAL CONNECTION

    fun selectTargetDevice(deviceId: String) {
        _state.update { it.copy(selectedTargetDeviceId = deviceId) }
    }

    fun refreshDiscovery() {
        viewModelScope.launch(Dispatchers.IO) {
            val ip = MdnsDiscoveryManager.detectLocalIpv4()
            _state.update { it.copy(localIpAddress = ip) }
            if (_state.value.settings.discoveryEnabled) {
                mdnsDiscovery.start(currentLocalIdentity())
                _state.update { it.copy(statusBannerMessage = str(R.string.discovery_scanning)) }
            } else {
                _state.update { it.copy(statusBannerMessage = str(R.string.discovery_enable_hint)) }
            }
        }
    }

    fun connectManualDevice(ipInput: String, portInput: String): String? {
        val cleanIp = ipInput.trim()
        if (cleanIp.isEmpty()) return str(R.string.err_ip_empty)
        val parsedPort = portInput.trim().toIntOrNull() ?: return str(R.string.err_port_number)
        if (!ProtocolConstants.isValidPort(parsedPort)) {
            return str(R.string.err_port_range, ProtocolConstants.MIN_USER_PORT, ProtocolConstants.MAX_USER_PORT)
        }

        val placeholderId = "manual-$cleanIp-$parsedPort"
        val connectingDevice = Device(
            id = placeholderId,
            name = str(R.string.connecting_device, cleanIp),
            deviceType = DeviceType.WINDOWS,
            ipAddress = cleanIp,
            port = parsedPort,
            status = ConnectionStatus.CONNECTING,
            isManual = true
        )

        _state.update { s ->
            val filtered = s.nearbyDevices.filterNot { it.ipAddress == cleanIp && it.port == parsedPort }
            s.copy(
                nearbyDevices = listOf(connectingDevice) + filtered,
                selectedTargetDeviceId = placeholderId,
                statusBannerMessage = str(R.string.connecting_to_ip, cleanIp)
            )
        }

        viewModelScope.launch(Dispatchers.IO) {
            val lang = _state.value.settings.language
            val (result, diag) = ConnectionDiagnostics.connectAndHandshakeWithDiagnostics(
                rawCandidates = listOf(cleanIp),
                port = parsedPort,
                local = currentLocalIdentity(),
                isManual = true,
                deviceIdHint = placeholderId,
                deviceNameHint = cleanIp,
                expectedFingerprint = null,
                clientIdentity = tlsIdentity,
                lang = lang
            )

            result.onSuccess { verified ->
                // Tolak tegas bila device_id sudah terdaftar di Trusted Devices dengan fingerprint berbeda.
                val trustCheck = TrustedDevice.verifyIdentity(
                    _state.value.trustedDevices,
                    verified.id,
                    verified.certFingerprint
                )
                if (trustCheck == TrustCheckResult.FINGERPRINT_MISMATCH) {
                    val mismatchDiag = ConnectionDiagnostics.buildDiagnostic(
                        lang = lang,
                        connectionId = diag.connectionId,
                        deviceId = verified.id,
                        deviceName = verified.name,
                        errorCode = DiagnosticErrorCode.TLS_FINGERPRINT_MISMATCH,
                        technical = diag.technical,
                        rawTechnicalError = "Peer TLS fingerprint did not match pinned Trusted Device entry."
                    )
                    val mismatchMsg = mismatchDiag.title
                    _state.update { s ->
                        val updated = s.nearbyDevices.map { d ->
                            if (d.id == placeholderId) {
                                d.copy(
                                    name = verified.name,
                                    status = ConnectionStatus.DISCONNECTED,
                                    lastError = mismatchMsg
                                )
                            } else {
                                d
                            }
                        }
                        s.copy(
                            nearbyDevices = updated,
                            statusBannerMessage = mismatchMsg,
                            lastDiagnostic = mismatchDiag,
                            diagnosticsTargetId = verified.id
                        )
                    }
                    return@onSuccess
                }

                _state.update { s ->
                    val others = s.nearbyDevices.filterNot {
                        it.id == placeholderId || it.id == verified.id ||
                            (it.ipAddress == verified.ipAddress && it.port == verified.port)
                    }
                    s.copy(
                        nearbyDevices = listOf(verified) + others,
                        selectedTargetDeviceId = verified.id,
                        statusBannerMessage = str(R.string.connected_to, verified.name),
                        lastDiagnostic = diag,
                        diagnosticsTargetId = verified.id
                    )
                }
            }.onFailure { err ->
                Log.w("Ferrash", "Manual connect failed for $cleanIp:$parsedPort: ${err.message}", err)
                val friendly = diag.title
                _state.update { s ->
                    val updated = s.nearbyDevices.map { d ->
                        if (d.id == placeholderId) {
                            d.copy(
                                name = str(R.string.manual_device_label, cleanIp),
                                status = ConnectionStatus.DISCONNECTED,
                                lastError = friendly
                            )
                        } else {
                            d
                        }
                    }
                    s.copy(
                        nearbyDevices = updated,
                        statusBannerMessage = friendly,
                        lastDiagnostic = diag,
                        diagnosticsTargetId = placeholderId
                    )
                }
            }
        }
        return null
    }

    // SAF FILE SELECTION & FILE SENDER

    fun addSelectedUris(uris: List<Uri>) {
        if (uris.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            val resolved = ArrayList<SelectedFile>(uris.size)
            for (uri in uris) {
                runCatching {
                    appContext.contentResolver.takePersistableUriPermission(
                        uri,
                        Intent.FLAG_GRANT_READ_URI_PERMISSION
                    )
                }
                AndroidTransferStorage.resolveSelectedFileFromUri(appContext, uri)?.let {
                    resolved.add(it)
                }
            }
            if (resolved.isEmpty()) {
                _state.update { it.copy(statusBannerMessage = str(R.string.files_unreadable)) }
                return@launch
            }
            _state.update { s ->
                val existingUris = s.selectedFiles.mapNotNull { it.contentUri }.toHashSet()
                val uniqueNew = resolved.filter { it.contentUri !in existingUris }
                s.copy(
                    selectedFiles = s.selectedFiles + uniqueNew,
                    statusBannerMessage = if (uniqueNew.isNotEmpty()) {
                        str(R.string.files_ready_to_send, uniqueNew.size)
                    } else {
                        str(R.string.files_already_selected)
                    }
                )
            }
        }
    }

    fun addSelectedFolderUri(treeUri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                appContext.contentResolver.takePersistableUriPermission(
                    treeUri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
            }
            val resolved = AndroidTransferStorage.resolveSelectedFilesFromFolderUri(appContext, treeUri)
            if (resolved.isEmpty()) {
                _state.update { it.copy(statusBannerMessage = str(R.string.files_unreadable)) }
                return@launch
            }
            _state.update { s ->
                val existingUris = s.selectedFiles.mapNotNull { it.contentUri }.toHashSet()
                val uniqueNew = resolved.filter { it.contentUri !in existingUris }
                s.copy(
                    selectedFiles = s.selectedFiles + uniqueNew,
                    statusBannerMessage = if (uniqueNew.isNotEmpty()) {
                        str(R.string.files_ready_to_send, uniqueNew.size)
                    } else {
                        str(R.string.files_already_selected)
                    }
                )
            }
        }
    }

    fun removeSelectedFile(fileId: String) {
        _state.update { s -> s.copy(selectedFiles = s.selectedFiles.filterNot { it.id == fileId }) }
    }

    fun clearSelectedFiles() {
        _state.update { it.copy(selectedFiles = emptyList()) }
    }

    fun startRealFileSend(): Boolean {
        val current = _state.value
        val target = current.nearbyDevices.find { it.id == current.selectedTargetDeviceId } ?: return false
        if (current.selectedFiles.isEmpty()) return false

        val sources = current.selectedFiles.mapNotNull { file ->
            val uriStr = file.contentUri ?: return@mapNotNull null
            SafFileSource(
                context = appContext,
                uri = Uri.parse(uriStr),
                name = file.name,
                sizeBytes = file.sizeBytes,
                relativePath = file.relativePath
            )
        }
        if (sources.isEmpty()) {
            _state.update { it.copy(statusBannerMessage = str(R.string.select_file_first)) }
            return false
        }

        val transferId = "tx-${UUID.randomUUID()}"
        val cancelHandle = TransferCancelHandle()
        cancelRegistry[transferId] = cancelHandle

        val pinnedExpectedFp = TrustedDevice.pinnedFingerprintFor(current.trustedDevices, target.id)
            ?: target.certFingerprint

        val sourceDescriptors = current.selectedFiles.mapIndexedNotNull { idx, file ->
            val uriStr = file.contentUri ?: return@mapIndexedNotNull null
            PersistedOutboundFile(
                fileIndex = idx,
                sourceUriOrPath = uriStr,
                isContentUri = true,
                name = file.name,
                relativePath = file.relativePath,
                expectedSize = file.sizeBytes,
                completed = false
            )
        }

        val request = SendTransferRequest(
            transferId = transferId,
            targetHost = target.ipAddress,
            targetPort = target.port,
            targetName = target.name,
            expectedFingerprint = pinnedExpectedFp,
            files = sources,
            local = currentLocalIdentity(),
            clientIdentity = tlsIdentity
        )

        TransferForegroundService.updateProgress(
            context = appContext,
            title = str(R.string.notif_sending_to, target.name),
            detail = str(R.string.notif_preparing),
            progressPercent = 0
        )

        viewModelScope.launch(Dispatchers.IO) {
            try {
                val lang = _state.value.settings.language
                val (ordered, addrErr) = ConnectionDiagnostics.parseAndOrderCandidates(
                    target.allCandidateIps(),
                    target.port
                )
                if (addrErr != null) {
                    val (code, detail) = addrErr
                    val diag = ConnectionDiagnostics.buildDiagnostic(
                        lang = lang,
                        connectionId = transferId,
                        deviceId = target.id,
                        deviceName = target.name,
                        errorCode = code,
                        technical = TechnicalDiagnosticDetails(
                            destinationIp = target.ipAddress,
                            destinationPort = target.port
                        ),
                        rawTechnicalError = detail
                    )
                    _state.update { it.copy(lastDiagnostic = diag, diagnosticsTargetId = target.id, statusBannerMessage = diag.title) }
                    return@launch
                }

                val targetCandidates = ordered.map { it.raw }
                var chosenHost = targetCandidates.first()
                var v2Outcome = V2TransferEngine.runV2SendTransfer(
                    req = request.copy(targetHost = chosenHost),
                    cancelHandle = cancelHandle,
                    outboundStore = outboundResumeStore,
                    targetDeviceId = target.id,
                    candidateIps = targetCandidates,
                    sourceDescriptors = sourceDescriptors,
                    onEvent = ::handleTransferEvent
                )
                if (v2Outcome.errorCode in setOf(
                        FerrashErrorCode.CONN_REFUSED,
                        FerrashErrorCode.CONN_TIMEOUT,
                        FerrashErrorCode.HOST_UNREACHABLE
                    ) && targetCandidates.size > 1
                ) {
                    for (fallbackHost in targetCandidates.drop(1)) {
                        chosenHost = fallbackHost
                        v2Outcome = V2TransferEngine.runV2SendTransfer(
                            req = request.copy(targetHost = chosenHost),
                            cancelHandle = cancelHandle,
                            outboundStore = outboundResumeStore,
                            targetDeviceId = target.id,
                            candidateIps = targetCandidates,
                            sourceDescriptors = sourceDescriptors,
                            onEvent = ::handleTransferEvent
                        )
                        if (v2Outcome.errorCode == null || v2Outcome.errorCode !in setOf(
                                FerrashErrorCode.CONN_REFUSED,
                                FerrashErrorCode.CONN_TIMEOUT,
                                FerrashErrorCode.HOST_UNREACHABLE
                            )
                        ) {
                            break
                        }
                    }
                }

                if (v2Outcome.errorCode == FerrashErrorCode.UNSUPPORTED_VERSION) {
                    TransferSender.runSendTransfer(
                        req = request.copy(targetHost = chosenHost),
                        cancelHandle = cancelHandle,
                        onEvent = ::handleTransferEvent
                    )
                } else if (v2Outcome.errorCode != null) {
                    val diagCode = ConnectionDiagnostics.fromFerrashErrorCode(
                        v2Outcome.errorCode!!,
                        v2Outcome.errorMessage
                    )
                    val diag = ConnectionDiagnostics.buildDiagnostic(
                        lang = lang,
                        connectionId = transferId,
                        deviceId = target.id,
                        deviceName = target.name,
                        errorCode = diagCode,
                        technical = TechnicalDiagnosticDetails(
                            destinationIp = chosenHost,
                            addressFamily = if (':' in chosenHost) "IPv6" else "IPv4",
                            destinationPort = target.port,
                            attemptedCandidates = ordered.map { "${it.raw} (${it.addressFamily})" },
                            osError = v2Outcome.errorMessage
                        ),
                        rawTechnicalError = v2Outcome.errorMessage ?: v2Outcome.errorCode!!.symbolic
                    )
                    _state.update { it.copy(lastDiagnostic = diag, diagnosticsTargetId = target.id, statusBannerMessage = diag.title) }
                }
            } finally {
                cancelRegistry.remove(transferId)
            }
        }
        return true
    }

    /**
     * Resumes an interrupted outbound v2 transfer from its last receiver-verified offset.
     * Re-resolves the latest discovered IP if the peer reconnected on a new address and guards
     * against concurrent Resume/Cancel races.
     */
    fun resumeInterruptedTransfer(transferId: String) {
        if (!activeResumeIds.add(transferId)) return
        val identity = tlsIdentity
        if (identity == null) {
            activeResumeIds.remove(transferId)
            _state.update { it.copy(statusBannerMessage = str(R.string.err_init_connection)) }
            return
        }

        val cancelHandle = TransferCancelHandle()
        cancelRegistry[transferId] = cancelHandle

        viewModelScope.launch(Dispatchers.IO) {
            try {
                val lang = _state.value.settings.language
                val record = outboundResumeStore.get(transferId)
                if (record == null) {
                    val diag = ConnectionDiagnostics.buildDiagnostic(
                        lang = lang,
                        connectionId = transferId,
                        deviceId = null,
                        deviceName = null,
                        errorCode = DiagnosticErrorCode.RESUME_EXPIRED,
                        technical = TechnicalDiagnosticDetails(),
                        rawTechnicalError = "Resume session not found or expired."
                    )
                    markTransferNonResumable(transferId, diag.title)
                    _state.update { it.copy(lastDiagnostic = diag, statusBannerMessage = diag.title) }
                    return@launch
                }

                // Prefer latest discovered peer IP/port if the peer reconnected on a different address.
                val livePeer = _state.value.nearbyDevices.firstOrNull { d ->
                    (record.targetDeviceId != null && d.id == record.targetDeviceId) ||
                        (record.expectedFingerprint != null && d.certFingerprint.equals(record.expectedFingerprint, ignoreCase = true))
                }
                val rawCandidates = buildList {
                    livePeer?.allCandidateIps()?.forEach { add(it) }
                    record.candidateIps.forEach { if (it !in this) add(it) }
                    if (record.targetHost !in this) add(record.targetHost)
                }
                val targetPort = livePeer?.port ?: record.targetPort
                val (ordered, addrErr) = ConnectionDiagnostics.parseAndOrderCandidates(rawCandidates, targetPort)
                if (addrErr != null) {
                    val (code, detail) = addrErr
                    val diag = ConnectionDiagnostics.buildDiagnostic(
                        lang = lang,
                        connectionId = transferId,
                        deviceId = record.targetDeviceId,
                        deviceName = record.targetName,
                        errorCode = code,
                        technical = TechnicalDiagnosticDetails(
                            destinationIp = record.targetHost,
                            destinationPort = targetPort
                        ),
                        rawTechnicalError = detail
                    )
                    _state.update { it.copy(lastDiagnostic = diag, statusBannerMessage = diag.title) }
                    return@launch
                }

                // Rebuild live file sources (querying current SAF/File size so edits are caught immediately).
                val pairs = ArrayList<Pair<TransferFileSource, FileEntryV2>>(record.files.size)
                for (f in record.files) {
                    val entry = FileEntryV2(f.fileIndex, f.name, f.expectedSize, f.relativePath)
                    val src: TransferFileSource = if (f.isContentUri) {
                        val uri = Uri.parse(f.sourceUriOrPath)
                        val liveMeta = AndroidTransferStorage.resolveSelectedFileFromUri(appContext, uri)
                        val liveSize = liveMeta?.sizeBytes ?: -1L
                        SafFileSource(appContext, uri, f.name, liveSize, f.relativePath)
                    } else {
                        LocalFileSource(File(f.sourceUriOrPath), name = f.name, relativePath = f.relativePath)
                    }
                    pairs.add(src to entry)
                }

                val candidates = ordered.map { it.raw }
                var chosenHost = candidates.first()
                var alreadyCompletedBytes = record.files.filter { it.completed }.sumOf { it.expectedSize }
                val pendingFiles = record.files.filter { !it.completed }

                if (pendingFiles.isEmpty()) {
                    outboundResumeStore.remove(transferId)
                    return@launch
                }

                TransferForegroundService.updateProgress(
                    context = appContext,
                    title = str(R.string.notif_sending_to, record.targetName),
                    detail = str(R.string.progress_resuming),
                    progressPercent = ((alreadyCompletedBytes.toDouble() / record.totalBytes.coerceAtLeast(1L)) * 100.0).toInt()
                )

                for (fileSpec in pendingFiles) {
                    if (cancelHandle.cancelled.get()) break

                    var handle = ClientResumeHandleV2(
                        transferId = record.transferId,
                        resumeToken = record.resumeToken,
                        manifestSha256 = record.manifestSha256,
                        targetHost = chosenHost,
                        targetPort = targetPort,
                        targetName = record.targetName,
                        expectedFingerprint = record.expectedFingerprint,
                        files = pairs
                    )

                    var outcome = V2TransferEngine.runV2ResumeFile(
                        handle = handle,
                        fileIndex = fileSpec.fileIndex,
                        local = currentLocalIdentity(),
                        clientIdentity = identity,
                        cancelHandle = cancelHandle,
                        outboundStore = outboundResumeStore,
                        alreadyCompletedBytes = alreadyCompletedBytes,
                        onEvent = ::handleTransferEvent
                    )

                    if (outcome.errorCode in setOf(
                            FerrashErrorCode.CONN_REFUSED,
                            FerrashErrorCode.CONN_TIMEOUT,
                            FerrashErrorCode.HOST_UNREACHABLE
                        ) && candidates.size > 1
                    ) {
                        for (fallbackHost in candidates.drop(1)) {
                            if (cancelHandle.cancelled.get()) break
                            chosenHost = fallbackHost
                            handle = handle.copy(targetHost = chosenHost)
                            outcome = V2TransferEngine.runV2ResumeFile(
                                handle = handle,
                                fileIndex = fileSpec.fileIndex,
                                local = currentLocalIdentity(),
                                clientIdentity = identity,
                                cancelHandle = cancelHandle,
                                outboundStore = outboundResumeStore,
                                alreadyCompletedBytes = alreadyCompletedBytes,
                                onEvent = ::handleTransferEvent
                            )
                            if (outcome.errorCode == null || outcome.errorCode !in setOf(
                                    FerrashErrorCode.CONN_REFUSED,
                                    FerrashErrorCode.CONN_TIMEOUT,
                                    FerrashErrorCode.HOST_UNREACHABLE
                                )
                            ) {
                                break
                            }
                        }
                    }

                    if (outcome.finalState == V2TransferState.COMPLETED) {
                        alreadyCompletedBytes += fileSpec.expectedSize
                        continue
                    }

                    if (outcome.finalState == V2TransferState.CANCELLED) {
                        break
                    }

                    if (outcome.errorCode != null) {
                        val code = outcome.errorCode!!
                        val diagCode = ConnectionDiagnostics.fromFerrashErrorCode(code, outcome.errorMessage)
                        val diag = ConnectionDiagnostics.buildDiagnostic(
                            lang = lang,
                            connectionId = transferId,
                            deviceId = record.targetDeviceId,
                            deviceName = record.targetName,
                            errorCode = diagCode,
                            technical = TechnicalDiagnosticDetails(
                                destinationIp = chosenHost,
                                addressFamily = if (':' in chosenHost) "IPv6" else "IPv4",
                                destinationPort = targetPort,
                                attemptedCandidates = ordered.map { "${it.raw} (${it.addressFamily})" },
                                osError = outcome.errorMessage
                            ),
                            rawTechnicalError = outcome.errorMessage ?: code.symbolic
                        )
                        val fatalResume = code in setOf(
                            FerrashErrorCode.RESUME_EXPIRED,
                            FerrashErrorCode.RESUME_TOKEN_INVALID,
                            FerrashErrorCode.RESUME_MANIFEST_MISMATCH,
                            FerrashErrorCode.RESUME_PREFIX_MISMATCH,
                            FerrashErrorCode.TRUST_REVOKED,
                            FerrashErrorCode.UNSUPPORTED_VERSION
                        )
                        if (fatalResume) {
                            markTransferNonResumable(transferId, diag.title)
                        } else if (outcome.finalState != V2TransferState.INTERRUPTED) {
                            // Transient connect failure before streaming: keep transfer in INTERRUPTED & resumable.
                            handleTransferEvent(
                                TransferEvent.Interrupted(
                                    transferId = transferId,
                                    direction = TransferDirection.SENT,
                                    peerName = record.targetName,
                                    summaryName = record.summaryName(),
                                    transferredBytes = maxOf(record.transferredBytes, alreadyCompletedBytes),
                                    totalBytes = record.totalBytes,
                                    canResume = true,
                                    error = diag.title
                                )
                            )
                        }
                        _state.update {
                            it.copy(
                                lastDiagnostic = diag,
                                diagnosticsTargetId = record.targetDeviceId,
                                statusBannerMessage = diag.title
                            )
                        }
                    }
                    break
                }
            } finally {
                cancelRegistry.remove(transferId)
                activeResumeIds.remove(transferId)
                stopForegroundIfIdle()
            }
        }
    }

    /**
     * Discards an interrupted resume session and restarts a completely fresh transfer from byte 0.
     * Deliberately distinct from [resumeInterruptedTransfer].
     */
    fun retryInterruptedFromBeginning(transferId: String) {
        compositeCancelRegistry.cancelByTransferId(transferId)
        cancelRegistry[transferId]?.cancel()

        viewModelScope.launch(Dispatchers.IO) {
            val record = outboundResumeStore.get(transferId)
            outboundResumeStore.remove(transferId)
            _state.update { s ->
                s.copy(activeTransfers = s.activeTransfers.filterNot { it.transferId == transferId })
            }
            if (record == null) {
                _state.update { it.copy(statusBannerMessage = str(R.string.err_file_not_found)) }
                return@launch
            }

            val sources = ArrayList<TransferFileSource>(record.files.size)
            val freshDescriptors = ArrayList<PersistedOutboundFile>(record.files.size)
            for ((idx, f) in record.files.withIndex()) {
                if (f.isContentUri) {
                    val uri = Uri.parse(f.sourceUriOrPath)
                    val meta = AndroidTransferStorage.resolveSelectedFileFromUri(appContext, uri)
                    if (meta == null) {
                        _state.update { it.copy(statusBannerMessage = str(R.string.files_unreadable)) }
                        return@launch
                    }
                    sources.add(SafFileSource(appContext, uri, f.name, meta.sizeBytes, f.relativePath))
                    freshDescriptors.add(f.copy(fileIndex = idx, expectedSize = meta.sizeBytes, completed = false))
                } else {
                    val file = File(f.sourceUriOrPath)
                    if (!file.exists()) {
                        _state.update { it.copy(statusBannerMessage = str(R.string.err_file_not_found)) }
                        return@launch
                    }
                    sources.add(LocalFileSource(file, name = f.name, relativePath = f.relativePath))
                    freshDescriptors.add(f.copy(fileIndex = idx, expectedSize = file.length(), completed = false))
                }
            }

            val livePeer = _state.value.nearbyDevices.firstOrNull { d ->
                (record.targetDeviceId != null && d.id == record.targetDeviceId) ||
                    (record.expectedFingerprint != null && d.certFingerprint.equals(record.expectedFingerprint, ignoreCase = true))
            }
            val rawCandidates = buildList {
                livePeer?.allCandidateIps()?.forEach { add(it) }
                record.candidateIps.forEach { if (it !in this) add(it) }
                if (record.targetHost !in this) add(record.targetHost)
            }
            val targetPort = livePeer?.port ?: record.targetPort
            val newTransferId = "tx-${UUID.randomUUID()}"
            val newCancel = TransferCancelHandle()
            cancelRegistry[newTransferId] = newCancel

            val request = SendTransferRequest(
                transferId = newTransferId,
                targetHost = rawCandidates.firstOrNull() ?: record.targetHost,
                targetPort = targetPort,
                targetName = livePeer?.name ?: record.targetName,
                expectedFingerprint = record.expectedFingerprint,
                files = sources,
                local = currentLocalIdentity(),
                clientIdentity = tlsIdentity
            )

            try {
                val lang = _state.value.settings.language
                val (ordered, _) = ConnectionDiagnostics.parseAndOrderCandidates(rawCandidates, targetPort)
                val targetCandidates = ordered.map { it.raw }.ifEmpty { listOf(request.targetHost) }
                var chosenHost = targetCandidates.first()
                var outcome = V2TransferEngine.runV2SendTransfer(
                    req = request.copy(targetHost = chosenHost),
                    cancelHandle = newCancel,
                    outboundStore = outboundResumeStore,
                    targetDeviceId = record.targetDeviceId,
                    candidateIps = targetCandidates,
                    sourceDescriptors = freshDescriptors,
                    onEvent = ::handleTransferEvent
                )
                if (outcome.errorCode == FerrashErrorCode.UNSUPPORTED_VERSION) {
                    TransferSender.runSendTransfer(
                        req = request.copy(targetHost = chosenHost),
                        cancelHandle = newCancel,
                        onEvent = ::handleTransferEvent
                    )
                } else if (outcome.errorCode != null) {
                    val diagCode = ConnectionDiagnostics.fromFerrashErrorCode(outcome.errorCode!!, outcome.errorMessage)
                    val diag = ConnectionDiagnostics.buildDiagnostic(
                        lang = lang,
                        connectionId = newTransferId,
                        deviceId = record.targetDeviceId,
                        deviceName = request.targetName,
                        errorCode = diagCode,
                        technical = TechnicalDiagnosticDetails(
                            destinationIp = chosenHost,
                            addressFamily = if (':' in chosenHost) "IPv6" else "IPv4",
                            destinationPort = targetPort,
                            osError = outcome.errorMessage
                        ),
                        rawTechnicalError = outcome.errorMessage ?: outcome.errorCode!!.symbolic
                    )
                    _state.update { it.copy(lastDiagnostic = diag, statusBannerMessage = diag.title) }
                }
            } finally {
                cancelRegistry.remove(newTransferId)
                stopForegroundIfIdle()
            }
        }
    }

    private fun markTransferNonResumable(transferId: String, reason: String) {
        _state.update { s ->
            s.copy(
                activeTransfers = s.activeTransfers.map { item ->
                    if (item.transferId == transferId) {
                        item.copy(
                            status = TransferStatus.INTERRUPTED,
                            canResume = false,
                            speedMbPerSec = 0f,
                            etaSeconds = null,
                            detailMessage = reason
                        )
                    } else {
                        item
                    }
                }
            )
        }
    }

    // SMART CONNECTION DIAGNOSTICS

    fun openDiagnostics(autoRunIfEmpty: Boolean = true) {
        _state.update { it.copy(showDiagnosticsDialog = true) }
        if (autoRunIfEmpty && _state.value.lastDiagnostic == null) {
            runDiagnostics()
        }
    }

    fun dismissDiagnostics() {
        _state.update { it.copy(showDiagnosticsDialog = false) }
    }

    fun runDiagnostics() {
        val snap = _state.value
        val targetDev = snap.diagnosticsTargetId?.let { id -> snap.nearbyDevices.find { it.id == id } }
            ?: snap.selectedTargetDeviceId?.let { id -> snap.nearbyDevices.find { it.id == id } }
            ?: snap.nearbyDevices.firstOrNull()

        _state.update { it.copy(diagnosticsRunning = true) }

        viewModelScope.launch(Dispatchers.IO) {
            val lang = _state.value.settings.language
            val candidates = targetDev?.allCandidateIps()
                ?: snap.lastDiagnostic?.technical?.destinationIp?.let { listOf(it) }
                ?: emptyList()
            val port = targetDev?.port
                ?: snap.lastDiagnostic?.technical?.destinationPort
                ?: snap.settings.port
            val expectedFp = targetDev?.let { dev ->
                snap.trustedDevices.find { it.deviceId == dev.id }?.certFingerprint ?: dev.certFingerprint
            }

            val diag = ConnectionDiagnostics.runReadOnlyDiagnostics(
                rawCandidates = candidates,
                port = port,
                deviceIdHint = targetDev?.id ?: snap.lastDiagnostic?.deviceId,
                deviceNameHint = targetDev?.name ?: snap.lastDiagnostic?.deviceName,
                advertisedReady = targetDev?.receiveReady,
                expectedFingerprint = expectedFp,
                local = currentLocalIdentity(),
                clientIdentity = tlsIdentity,
                lang = lang
            )
            _state.update { it.copy(diagnosticsRunning = false, lastDiagnostic = diag) }
        }
    }

    fun retryDiagnosticsConnection() {
        val snap = _state.value
        val targetIp = snap.lastDiagnostic?.technical?.destinationIp
        val targetPort = snap.lastDiagnostic?.technical?.destinationPort ?: snap.settings.port
        if (!targetIp.isNullOrBlank()) {
            _state.update { it.copy(showDiagnosticsDialog = false) }
            connectManualDevice(targetIp, targetPort.toString())
        } else {
            runDiagnostics()
        }
    }

    // INCOMING APPROVAL, AUTO ACCEPT & TRUSTED DEVICES

    fun updateIncomingConflictResolution(requestId: String, resolution: ConflictResolution) {
        _state.update { s ->
            s.copy(
                incomingRequests = s.incomingRequests.map { req ->
                    if (req.id == requestId) req.copy(selectedConflictResolution = resolution) else req
                }
            )
        }
    }

    fun updateIncomingTrustSender(requestId: String, trust: Boolean) {
        _state.update { s ->
            s.copy(
                incomingRequests = s.incomingRequests.map { req ->
                    if (req.id == requestId) req.copy(trustSender = trust) else req
                }
            )
        }
    }

    fun acceptIncomingRequest(requestId: String) {
        val handle = pendingOfferHandles.remove(requestId) ?: return
        val currentReq = _state.value.incomingRequests.find { it.id == requestId }
        val resolution = currentReq?.selectedConflictResolution
            ?: _state.value.settings.defaultConflictResolution
        val shouldTrust = currentReq?.trustSender == true && currentReq.isSenderAuthenticated

        if (shouldTrust) {
            val fp = currentReq?.authenticatedFingerprint
            if (fp != null && TrustedDevice.isValidFingerprint(fp)) {
                addTrustedDeviceInternal(
                    TrustedDevice(
                        deviceId = currentReq.senderId,
                        deviceName = currentReq.senderName,
                        deviceType = currentReq.senderType,
                        certFingerprint = fp
                    )
                )
            }
        }

        _state.update { s ->
            s.copy(incomingRequests = s.incomingRequests.filterNot { it.id == requestId })
        }

        TransferForegroundService.updateProgress(
            context = appContext,
            title = str(R.string.notif_receiving_from, handle.request.senderName),
            detail = handle.request.summaryName,
            progressPercent = 0
        )
        handle.decision.complete(
            IncomingApproval(accepted = true, conflictResolution = resolution)
        )
    }

    fun rejectIncomingRequest(requestId: String) {
        val handle = pendingOfferHandles.remove(requestId) ?: return
        _state.update { s ->
            s.copy(incomingRequests = s.incomingRequests.filterNot { it.id == requestId })
        }
        handle.decision.complete(
            IncomingApproval(accepted = false, reason = str(R.string.transfer_rejected))
        )
    }

    fun pauseActiveTransfer(transferId: String) {
        val handle = cancelRegistry[transferId] ?: return
        handle.requestPause()
        _state.update { s ->
            s.copy(statusBannerMessage = str(R.string.transfer_pausing))
        }
    }

    fun cancelActiveTransfer(transferId: String) {
        compositeCancelRegistry.cancelByTransferId(transferId)
        val liveHandle = cancelRegistry[transferId]
        liveHandle?.cancel()

        val existing = _state.value.activeTransfers.firstOrNull { it.transferId == transferId }
        if (existing != null && existing.status.isInterrupted && liveHandle == null) {
            viewModelScope.launch(Dispatchers.IO) {
                outboundResumeStore.remove(transferId)
            }
            val record = TransferRecord(
                id = "hist-${UUID.randomUUID().toString().take(8)}",
                fileName = existing.fileName,
                peerName = existing.peerName,
                direction = existing.direction,
                timestampLabel = currentTimestampLabel(),
                sizeBytes = existing.totalBytes,
                status = TransferStatus.CANCELLED
            )
            _state.update { s ->
                s.copy(
                    activeTransfers = s.activeTransfers.filterNot { it.transferId == transferId },
                    transferHistory = listOf(record) + s.transferHistory,
                    statusBannerMessage = str(R.string.err_cancelled)
                )
            }
            stopForegroundIfIdle()
        } else {
            _state.update { s ->
                s.copy(statusBannerMessage = str(R.string.transfer_cancelling))
            }
        }
    }

    fun setAutoAcceptEnabled(enabled: Boolean) {
        val updated = _state.value.settings.copy(autoAcceptEnabled = enabled)
        _state.update { s ->
            s.copy(
                settings = updated,
                statusBannerMessage = str(
                    if (enabled) R.string.auto_accept_enabled_banner else R.string.auto_accept_disabled_banner
                )
            )
        }
        persistSettingsAsync(updated)
    }

    fun pairWithQrCode(rawUri: String): String? {
        val payload = PairingPayload.parseUri(rawUri).getOrElse {
            return it.message ?: str(R.string.err_pair_code_invalid)
        }
        val host = payload.ip ?: return str(R.string.err_pair_code_no_ip)
        if (payload.deviceId == _state.value.settings.deviceId) {
            return str(R.string.err_pair_self)
        }

        _state.update { it.copy(statusBannerMessage = str(R.string.connecting_to_ip, host)) }

        viewModelScope.launch(Dispatchers.IO) {
            val result = FerrashConnection.connectAndHandshake(
                host = host,
                port = payload.port,
                local = currentLocalIdentity(),
                isManual = true,
                expectedFingerprint = payload.certFingerprint,
                clientIdentity = tlsIdentity
            )

            result.onSuccess { verified ->
                val actualFp = verified.certFingerprint
                if (verified.id != payload.deviceId ||
                    actualFp == null ||
                    !actualFp.equals(payload.certFingerprint, ignoreCase = true)
                ) {
                    _state.update {
                        it.copy(statusBannerMessage = str(R.string.err_fingerprint_mismatch, verified.name))
                    }
                    return@onSuccess
                }

                _state.update { s ->
                    val others = s.nearbyDevices.filterNot {
                        it.id == verified.id || (it.ipAddress == verified.ipAddress && it.port == verified.port)
                    }
                    s.copy(
                        nearbyDevices = listOf(verified) + others,
                        selectedTargetDeviceId = verified.id
                    )
                }

                addTrustedDeviceInternal(
                    TrustedDevice(
                        deviceId = verified.id,
                        deviceName = verified.name,
                        deviceType = verified.deviceType,
                        certFingerprint = actualFp
                    )
                )
            }.onFailure { err ->
                Log.w("Ferrash", "QR pinned pairing failed for $host:${payload.port}: ${err.message}", err)
                _state.update {
                    it.copy(statusBannerMessage = friendlyUiError(err.message))
                }
            }
        }
        return null
    }

    fun trustNearbyDevice(deviceId: String) {
        val dev = _state.value.nearbyDevices.find { it.id == deviceId } ?: return
        val fp = dev.certFingerprint ?: return
        if (!TrustedDevice.isValidFingerprint(fp)) return

        addTrustedDeviceInternal(
            TrustedDevice(
                deviceId = dev.id,
                deviceName = dev.name,
                deviceType = dev.deviceType,
                certFingerprint = fp
            )
        )
    }

    private fun addTrustedDeviceInternal(entry: TrustedDevice) {
        var nextList: List<TrustedDevice> = emptyList()
        _state.update { s ->
            val deduped = s.trustedDevices.filterNot {
                it.deviceId == entry.deviceId || it.certFingerprint.equals(entry.certFingerprint, ignoreCase = true)
            }
            nextList = listOf(entry) + deduped
            s.copy(
                trustedDevices = nextList,
                statusBannerMessage = str(R.string.trusted_added_banner, entry.deviceName)
            )
        }
        persistTrustedAsync(nextList)
    }

    fun removeTrustedDevice(deviceId: String) {
        val target = _state.value.trustedDevices.find { it.deviceId == deviceId } ?: return
        var nextList: List<TrustedDevice> = emptyList()
        _state.update { s ->
            nextList = s.trustedDevices.filterNot { it.deviceId == deviceId }
            s.copy(
                trustedDevices = nextList,
                statusBannerMessage = str(R.string.trusted_removed_banner, target.deviceName)
            )
        }
        persistTrustedAsync(nextList)
        viewModelScope.launch(Dispatchers.IO) {
            resumeStore.invalidatePeer(target.certFingerprint)
        }
    }

    // HISTORY & SETTINGS

    fun setHistoryFilter(filter: HistoryFilter) {
        _state.update { it.copy(historyFilter = filter) }
    }

    fun setHistoryQuery(query: String) {
        _state.update { it.copy(historyQuery = query) }
    }

    fun clearHistory() {
        _state.update { it.copy(transferHistory = emptyList(), statusBannerMessage = str(R.string.history_cleared)) }
    }

    fun updateLanguage(newLanguage: AppLanguage) {
        if (_state.value.settings.language == newLanguage) return
        localizedCtx = appContext.localizedContextFor(newLanguage)
        val updated = _state.value.settings.copy(language = newLanguage)
        _state.update { s ->
            s.copy(
                settings = updated,
                discoveryStatusText = if (!updated.discoveryEnabled) {
                    str(R.string.discovery_off)
                } else if (s.isScanning) {
                    str(R.string.discovery_scanning)
                } else {
                    str(R.string.discovery_paused)
                },
                statusBannerMessage = newLanguage.displayName
            )
        }
        persistSettingsAsync(updated)
    }

    fun updateDeviceName(newName: String): String? {
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return str(R.string.err_name_empty)
        if (trimmed.codePointCount(0, trimmed.length) > 64) return str(R.string.err_name_too_long)
        // Apply identical BiDi/zero-width/control validation as peer device names (R9).
        val validated = try {
            FerrashProtocol.sanitizeDeviceName(trimmed)
        } catch (_: Exception) {
            return str(R.string.err_name_invalid_chars)
        }
        val updated = _state.value.settings.copy(deviceName = validated)
        _state.update { s ->
            s.copy(
                settings = updated,
                statusBannerMessage = str(R.string.device_renamed, validated)
            )
        }
        persistSettingsAsync(updated)
        if (updated.discoveryEnabled) {
            viewModelScope.launch(Dispatchers.IO) { mdnsDiscovery.start(currentLocalIdentity()) }
        }
        return null
    }

    fun updatePort(portInput: String): String? {
        val parsed = portInput.trim().toIntOrNull() ?: return str(R.string.err_port_number)
        if (!ProtocolConstants.isValidPort(parsed)) {
            return str(R.string.err_port_range, ProtocolConstants.MIN_USER_PORT, ProtocolConstants.MAX_USER_PORT)
        }
        val updated = _state.value.settings.copy(port = parsed)
        _state.update { s ->
            s.copy(
                settings = updated,
                statusBannerMessage = str(R.string.port_updated, parsed)
            )
        }
        persistSettingsAsync(updated)
        viewModelScope.launch(Dispatchers.IO) {
            tlsIdentity?.let { tlsServer.start(it, parsed) }
            if (updated.discoveryEnabled) {
                mdnsDiscovery.start(currentLocalIdentity())
            }
        }
        return null
    }

    fun updateThemeMode(mode: ThemeMode) {
        val updated = _state.value.settings.copy(themeMode = mode)
        _state.update { s -> s.copy(settings = updated) }
        persistSettingsAsync(updated)
    }

    fun setDiscoveryEnabled(enabled: Boolean) {
        val updated = _state.value.settings.copy(discoveryEnabled = enabled)
        _state.update { s ->
            s.copy(
                settings = updated,
                discoveryStatusText = if (enabled) str(R.string.discovery_scanning) else str(R.string.discovery_off),
                isScanning = enabled
            )
        }
        persistSettingsAsync(updated)
        viewModelScope.launch(Dispatchers.IO) {
            if (enabled) {
                mdnsDiscovery.start(currentLocalIdentity())
            } else {
                mdnsDiscovery.stop()
            }
        }
    }

    fun setReceiveReady(ready: Boolean) {
        val updated = _state.value.settings.copy(receiveReady = ready)
        _state.update { s -> s.copy(settings = updated) }
        persistSettingsAsync(updated)
        if (updated.discoveryEnabled) {
            viewModelScope.launch(Dispatchers.IO) { mdnsDiscovery.start(currentLocalIdentity()) }
        }
    }

    /**
     * Synchronizes mDNS `ready` advertisement with Android foreground/background lifecycle:
     * when the app enters background while idle (no active transfer), Samsung/Android freezes
     * the process and drops incoming TCP; advertising `ready=0` prevents Windows from thinking
     * a frozen app is reachable, and returning to foreground restores `ready=1` & refreshes IP.
     */
    /** Immediately posts the latest active/paused transfer notification when leaving Ferrash. */
    fun flushNotificationOnLeave() {
        val list = _state.value.activeTransfers
        val active = list.firstOrNull { it.status.isActive }
        if (active != null) {
            pushActiveTransferNotification(active, force = true)
            return
        }
        val paused = list.firstOrNull { it.status.isInterrupted } ?: return
        val percent = (paused.progressFraction * 100f).toInt()
        val bytesText = "${ProtocolConstants.formatBytes(paused.transferredBytes)} / ${ProtocolConstants.formatBytes(paused.totalBytes)}"
        val statusLabel = str(paused.status.labelRes(paused.direction))
        TransferForegroundService.showPausedOrInterrupted(
            context = appContext,
            title = paused.fileName,
            detail = "$bytesText  •  $statusLabel",
            progressPercent = percent,
            transferId = paused.transferId,
            canResume = paused.canResume,
            resumeLabel = str(R.string.btn_resume_transfer),
            cancelLabel = str(R.string.btn_cancel)
        )
    }

    private fun pushActiveTransferNotification(active: ActiveTransfer, force: Boolean = false) {
        val percent = (active.progressFraction * 100f).toInt()
        val bytesText = "${ProtocolConstants.formatBytes(active.transferredBytes)} / ${ProtocolConstants.formatBytes(active.totalBytes)}"
        val metricParts = buildList {
            add(bytesText)
            if (active.speedMbPerSec > 0.05f) {
                add(String.format(Locale.US, "%.1f MB/s", active.speedMbPerSec))
            }
            active.etaSeconds?.let { eta ->
                add(str(R.string.eta_remaining, ProtocolConstants.formatEta(eta)))
            }
        }
        val canPauseNow = active.direction == TransferDirection.SENT &&
            (active.status == TransferStatus.TRANSFERRING || active.status == TransferStatus.RESUMING)
        TransferForegroundService.updateProgress(
            context = appContext,
            title = active.fileName,
            detail = metricParts.joinToString("  •  "),
            progressPercent = percent,
            transferId = active.transferId,
            canPause = canPauseNow,
            canResume = false,
            canCancel = true,
            pauseLabel = str(R.string.btn_pause),
            resumeLabel = str(R.string.btn_resume_transfer),
            cancelLabel = str(R.string.btn_cancel),
            force = force
        )
    }

    fun onAppForegroundChanged(inForeground: Boolean) {
        val s = _state.value
        if (!inForeground) {
            flushNotificationOnLeave()
        }
        if (!s.settings.discoveryEnabled || tlsIdentity == null) return
        val hasActiveTransfer = s.activeTransfers.any { it.status.isActive }
        viewModelScope.launch(Dispatchers.IO) {
            if (inForeground) {
                val freshIp = MdnsDiscoveryManager.detectLocalIpv4()
                _state.update { cur -> cur.copy(localIpAddress = freshIp) }
                mdnsDiscovery.start(currentLocalIdentity())
            } else if (!hasActiveTransfer && s.settings.receiveReady) {
                mdnsDiscovery.start(currentLocalIdentity().copy(receiveReady = false))
            }
        }
    }

    fun updateDefaultConflictResolution(resolution: ConflictResolution) {
        val updated = _state.value.settings.copy(defaultConflictResolution = resolution)
        _state.update { s -> s.copy(settings = updated) }
        persistSettingsAsync(updated)
    }

    fun setCustomReceiveFolder(treeUri: Uri?) {
        if (treeUri == null) {
            val updated = _state.value.settings.copy(
                receiveFolderTreeUri = null,
                receiveFolderLabel = "Downloads/Ferrash"
            )
            _state.update { s ->
                s.copy(
                    settings = updated,
                    statusBannerMessage = str(R.string.folder_reset)
                )
            }
            persistSettingsAsync(updated)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                appContext.contentResolver.takePersistableUriPermission(
                    treeUri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                )
            }
            val label = DocumentFile.fromTreeUri(appContext, treeUri)?.name
                ?: str(R.string.folder_chosen_fallback)
            val updated = _state.value.settings.copy(
                receiveFolderTreeUri = treeUri.toString(),
                receiveFolderLabel = label
            )
            _state.update { s ->
                s.copy(
                    settings = updated,
                    statusBannerMessage = str(R.string.folder_changed, label)
                )
            }
            preferences.saveSettings(updated)
        }
    }

    fun dismissBanner() {
        _state.update { it.copy(statusBannerMessage = null) }
    }

    // EVENT HANDLERS (Discovery, TLS Server, Sender, Receiver)

    private val discoveredLastSeenMs = java.util.concurrent.ConcurrentHashMap<String, Long>()

    companion object {
        internal const val DISCOVERY_STALE_TTL_MS = 180_000L

        internal data class DiscoveredUpsertResult(
            val devices: List<Device>,
            val selectedTargetDeviceId: String?,
            val accepted: Boolean
        )

        /**
         * Prevents a conflicting mDNS announcement from overwriting an existing fresh entry's
         * network/service identity (T2a / R11 / F8):
         * - Rejects overwrite if `existing` is manual.
         * - If `existing` is stale (`!isFresh`, > 180s), allows replacement so legitimate devices
         *   that changed IP or restarted can recover cleanly.
         * - While fresh, rejects both a different `mdnsServiceName` AND a different `ipAddress`
         *   (even if an attacker spoofs the exact same fullname + device_id on the LAN).
         */
        internal fun shouldRejectConflictingMdnsOverwrite(
            existing: Device,
            incomingServiceName: String,
            incomingIpAddress: String,
            isFresh: Boolean
        ): Boolean {
            if (existing.isManual) return true
            if (!isFresh) return false
            val curSvc = existing.mdnsServiceName
            if (curSvc != null && curSvc != incomingServiceName) return true
            if (existing.ipAddress.isNotBlank() &&
                incomingIpAddress.isNotBlank() &&
                existing.ipAddress != incomingIpAddress
            ) {
                return true
            }
            return false
        }

        /**
         * Only prunes stale (> 180s) entries when under discovery-table pressure or when the entry
         * already has a connection error, keeping healthy quiet LAN devices visible (R11).
         */
        internal fun shouldPruneStaleDiscovered(
            dev: Device,
            lastSeenMs: Long?,
            nowMs: Long,
            underPressure: Boolean
        ): Boolean {
            if (dev.isManual || dev.status == ConnectionStatus.CONNECTED) return false
            if (lastSeenMs == null) return false
            if (nowMs - lastSeenMs <= DISCOVERY_STALE_TTL_MS) return false
            return underPressure || dev.lastError != null
        }

        /**
         * Deterministic discovery upsert helper (T1 + T2a):
         * Reads the previous timestamp BEFORE updating `lastSeenMsMap` so `isFresh` reflects
         * the existing entry's true age, and only writes `nowMs` when the announcement is accepted.
         */
        internal fun applyDiscoveredUpsert(
            currentDevices: List<Device>,
            selectedTargetDeviceId: String?,
            lastSeenMsMap: MutableMap<String, Long>,
            incoming: Device,
            incomingServiceName: String,
            nowMs: Long
        ): DiscoveredUpsertResult {
            val previousLastSeenMs = lastSeenMsMap[incoming.id]
            val underPressure = currentDevices.count { !it.isManual } >= 32
            val freshExisting = currentDevices.filterNot { dev ->
                shouldPruneStaleDiscovered(dev, lastSeenMsMap[dev.id], nowMs, underPressure)
            }
            val existing = freshExisting.find { it.id == incoming.id }
            if (existing == null && freshExisting.count { !it.isManual } >= 64) {
                return DiscoveredUpsertResult(freshExisting, selectedTargetDeviceId, accepted = false)
            }
            val isFresh = existing != null &&
                (previousLastSeenMs == null || (nowMs - previousLastSeenMs) <= DISCOVERY_STALE_TTL_MS)
            if (existing != null &&
                shouldRejectConflictingMdnsOverwrite(
                    existing = existing,
                    incomingServiceName = incomingServiceName,
                    incomingIpAddress = incoming.ipAddress,
                    isFresh = isFresh
                )
            ) {
                return DiscoveredUpsertResult(freshExisting, selectedTargetDeviceId, accepted = false)
            }
            val merged = if (existing != null) {
                val cappedCandidates = if (existing.status == ConnectionStatus.CONNECTED) {
                    existing.candidateIps.take(4)
                } else {
                    incoming.candidateIps.distinct().take(4)
                }
                incoming.copy(
                    ipAddress = if (existing.status == ConnectionStatus.CONNECTED) existing.ipAddress else incoming.ipAddress,
                    candidateIps = cappedCandidates,
                    status = existing.status,
                    isManual = existing.isManual,
                    certFingerprint = existing.certFingerprint,
                    mdnsServiceName = incomingServiceName
                )
            } else {
                incoming.copy(
                    candidateIps = incoming.candidateIps.distinct().take(4),
                    mdnsServiceName = incomingServiceName
                )
            }
            lastSeenMsMap[merged.id] = nowMs
            val others = freshExisting.filterNot { it.id == merged.id }
            val updatedList = listOf(merged) + others
            return DiscoveredUpsertResult(
                devices = updatedList,
                selectedTargetDeviceId = selectedTargetDeviceId ?: merged.id,
                accepted = true
            )
        }
    }

    private fun handleDiscoveryEvent(event: DiscoveryEvent) {
        when (event) {
            is DiscoveryEvent.DeviceUpserted -> {
                val nowMs = System.currentTimeMillis()
                _state.update { s ->
                    val res = applyDiscoveredUpsert(
                        currentDevices = s.nearbyDevices,
                        selectedTargetDeviceId = s.selectedTargetDeviceId,
                        lastSeenMsMap = discoveredLastSeenMs,
                        incoming = event.device,
                        incomingServiceName = event.serviceName,
                        nowMs = nowMs
                    )
                    s.copy(
                        nearbyDevices = res.devices,
                        selectedTargetDeviceId = res.selectedTargetDeviceId
                    )
                }
            }
            is DiscoveryEvent.DeviceRemoved -> {
                _state.update { s ->
                    val remaining = s.nearbyDevices.filterNot {
                        !it.isManual && it.mdnsServiceName == event.serviceName
                    }
                    s.copy(
                        nearbyDevices = remaining,
                        selectedTargetDeviceId = if (remaining.any { it.id == s.selectedTargetDeviceId }) {
                            s.selectedTargetDeviceId
                        } else {
                            remaining.firstOrNull()?.id
                        }
                    )
                }
            }
            is DiscoveryEvent.StatusChanged -> {
                _state.update {
                    it.copy(
                        isScanning = event.scanning,
                        discoveryStatusText = friendlyDiscoveryStatus(event.message, event.scanning)
                    )
                }
            }
            is DiscoveryEvent.Error -> {
                Log.w("Ferrash", "Discovery error: ${event.message}")
                _state.update {
                    it.copy(
                        isScanning = false,
                        discoveryStatusText = friendlyUiError(event.message)
                    )
                }
            }
        }
    }

    private fun handleConnectionEvent(event: ConnectionEvent) {
        when (event) {
            is ConnectionEvent.ListenerStarted -> {
                _state.update { it.copy(listenerActive = true) }
            }
            is ConnectionEvent.ListenerFailed -> {
                Log.e("Ferrash", "Listener failed: ${event.error}")
                _state.update {
                    it.copy(listenerActive = false, statusBannerMessage = friendlyUiError(event.error))
                }
            }
            is ConnectionEvent.IncomingPeerVerified -> {
                val trustCheck = TrustedDevice.verifyIdentity(
                    _state.value.trustedDevices,
                    event.device.id,
                    event.device.certFingerprint
                )
                if (trustCheck == TrustCheckResult.FINGERPRINT_MISMATCH) {
                    _state.update {
                        it.copy(statusBannerMessage = str(R.string.err_fingerprint_mismatch, event.device.name))
                    }
                    return
                }
                _state.update { s ->
                    val others = s.nearbyDevices.filterNot { it.id == event.device.id }
                    s.copy(nearbyDevices = listOf(event.device) + others)
                }
            }
        }
    }

    private fun handleTransferEvent(event: TransferEvent) {
        when (event) {
            is TransferEvent.IncomingOffer -> {
                val snap = _state.value
                val rawReq = event.handle.request
                val trustCheck = TrustedDevice.verifyIdentity(
                    snap.trustedDevices,
                    rawReq.senderId,
                    rawReq.authenticatedFingerprint
                )

                // Tolak segera jika pengirim mengklaim device_id perangkat tepercaya tetapi sertifikat TLS tidak cocok.
                if (trustCheck == TrustCheckResult.FINGERPRINT_MISMATCH) {
                    event.handle.decision.complete(
                        IncomingApproval(
                            accepted = false,
                            conflictResolution = ConflictResolution.CANCEL,
                            reason = "Trusted device certificate fingerprint mismatch."
                        )
                    )
                    _state.update {
                        it.copy(statusBannerMessage = str(R.string.err_fingerprint_mismatch, rawReq.senderName))
                    }
                    return
                }

                val isTrustedAuthenticated =
                    snap.settings.autoAcceptEnabled && trustCheck == TrustCheckResult.TRUSTED

                if (isTrustedAuthenticated) {
                    val resolution = snap.settings.defaultConflictResolution
                    TransferForegroundService.updateProgress(
                        context = appContext,
                        title = str(R.string.notif_auto_receiving_from, rawReq.senderName),
                        detail = rawReq.summaryName,
                        progressPercent = 0
                    )
                    _state.update { s ->
                        s.copy(
                            statusBannerMessage = str(
                                R.string.auto_accepted_banner,
                                rawReq.senderName,
                                rawReq.summaryName
                            )
                        )
                    }
                    event.handle.decision.complete(
                        IncomingApproval(accepted = true, conflictResolution = resolution)
                    )
                    return
                }

                val req = rawReq.copy(
                    selectedConflictResolution = snap.settings.defaultConflictResolution,
                    trustSender = false
                )
                pendingOfferHandles[req.id] = event.handle
                _state.update { s ->
                    s.copy(
                        incomingRequests = listOf(req) + s.incomingRequests.filterNot { it.id == req.id },
                        statusBannerMessage = str(R.string.incoming_offer_banner, req.senderName, req.fileCount)
                    )
                }
            }
            is TransferEvent.Progress -> {
                val u = event.update
                val active = ActiveTransfer(
                    transferId = u.transferId,
                    direction = u.direction,
                    fileName = u.currentFileName,
                    currentFileIndex = u.currentFileIndex,
                    totalFiles = u.totalFiles,
                    peerName = u.peerName,
                    totalBytes = u.totalBytes,
                    transferredBytes = u.transferredBytes,
                    speedMbPerSec = u.speedMbPerSec,
                    etaSeconds = u.etaSeconds,
                    status = u.status,
                    detailMessage = friendlyProgressDetail(
                        status = u.status,
                        direction = u.direction,
                        peerName = u.peerName,
                        currentIndex = u.currentFileIndex,
                        totalFiles = u.totalFiles
                    )
                )
                _state.update { s ->
                    val existingIdx = s.activeTransfers.indexOfFirst { it.transferId == u.transferId }
                    val updated = if (existingIdx >= 0) {
                        s.activeTransfers.toMutableList().apply { set(existingIdx, active) }
                    } else {
                        listOf(active) + s.activeTransfers
                    }
                    s.copy(activeTransfers = updated)
                }
                pushActiveTransferNotification(active, force = false)
            }
            is TransferEvent.Completed -> {
                val record = TransferRecord(
                    id = "hist-${UUID.randomUUID().toString().take(8)}",
                    fileName = event.summaryName,
                    peerName = event.peerName,
                    direction = event.direction,
                    timestampLabel = currentTimestampLabel(),
                    sizeBytes = event.totalBytes,
                    status = TransferStatus.COMPLETED
                )
                val doneBanner = if (event.direction == TransferDirection.SENT) {
                    str(R.string.transfer_sent_done, event.summaryName)
                } else {
                    str(R.string.transfer_received_done, event.summaryName)
                }
                _state.update { s ->
                    val remaining = s.activeTransfers.filterNot { it.transferId == event.transferId }
                    s.copy(
                        activeTransfers = remaining,
                        transferHistory = listOf(record) + s.transferHistory,
                        statusBannerMessage = doneBanner
                    )
                }
                stopForegroundIfIdle()
            }
            is TransferEvent.Cancelled -> {
                Log.i("Ferrash", "Transfer cancelled (${event.transferId}): ${event.reason}")
                pendingOfferHandles.remove(event.transferId)
                val record = TransferRecord(
                    id = "hist-${UUID.randomUUID().toString().take(8)}",
                    fileName = event.summaryName,
                    peerName = event.peerName,
                    direction = event.direction,
                    timestampLabel = currentTimestampLabel(),
                    sizeBytes = event.totalBytes,
                    status = TransferStatus.CANCELLED
                )
                _state.update { s ->
                    s.copy(
                        incomingRequests = s.incomingRequests.filterNot { it.id == event.transferId },
                        activeTransfers = s.activeTransfers.filterNot { it.transferId == event.transferId },
                        transferHistory = listOf(record) + s.transferHistory,
                        statusBannerMessage = friendlyUiError(event.reason)
                    )
                }
                stopForegroundIfIdle()
            }
            is TransferEvent.Interrupted -> {
                Log.w("Ferrash", "Transfer ${if (event.isPaused) "paused" else "interrupted"} (${event.transferId}): ${event.error}")
                pendingOfferHandles.remove(event.transferId)
                val nextStatus = if (event.isPaused) TransferStatus.PAUSED else TransferStatus.INTERRUPTED
                val defaultDetail = if (event.isPaused) str(R.string.progress_paused) else str(R.string.progress_interrupted)
                val bannerText = if (event.isPaused) str(R.string.transfer_status_paused) else str(R.string.transfer_status_interrupted)
                var updatedSnapshot: ActiveTransfer? = null
                _state.update { s ->
                    val existing = s.activeTransfers.firstOrNull { it.transferId == event.transferId }
                    val updatedItem = ActiveTransfer(
                        transferId = event.transferId,
                        direction = event.direction,
                        fileName = existing?.fileName ?: event.summaryName,
                        currentFileIndex = existing?.currentFileIndex ?: 1,
                        totalFiles = existing?.totalFiles ?: 1,
                        peerName = event.peerName,
                        totalBytes = event.totalBytes,
                        transferredBytes = maxOf(existing?.transferredBytes ?: 0L, event.transferredBytes)
                            .coerceAtMost(event.totalBytes),
                        speedMbPerSec = 0f,
                        etaSeconds = null,
                        status = nextStatus,
                        detailMessage = event.error.ifBlank { defaultDetail },
                        canResume = event.canResume && event.direction == TransferDirection.SENT
                    )
                    updatedSnapshot = updatedItem
                    val remaining = s.activeTransfers.filterNot { it.transferId == event.transferId }
                    s.copy(
                        incomingRequests = s.incomingRequests.filterNot { it.id == event.transferId },
                        activeTransfers = listOf(updatedItem) + remaining,
                        statusBannerMessage = bannerText
                    )
                }
                val snapItem = updatedSnapshot
                if (snapItem != null && _state.value.activeTransfers.none { it.status.isActive }) {
                    val percent = (snapItem.progressFraction * 100f).toInt()
                    val bytesText = "${ProtocolConstants.formatBytes(snapItem.transferredBytes)} / ${ProtocolConstants.formatBytes(snapItem.totalBytes)}"
                    TransferForegroundService.showPausedOrInterrupted(
                        context = appContext,
                        title = snapItem.fileName,
                        detail = "$bytesText  •  $bannerText",
                        progressPercent = percent,
                        transferId = snapItem.transferId,
                        canResume = snapItem.canResume,
                        resumeLabel = str(R.string.btn_resume_transfer),
                        cancelLabel = str(R.string.btn_cancel)
                    )
                }
            }
            is TransferEvent.Failed -> {
                Log.w("Ferrash", "Transfer failed (${event.transferId}): ${event.error}")
                pendingOfferHandles.remove(event.transferId)
                val record = TransferRecord(
                    id = "hist-${UUID.randomUUID().toString().take(8)}",
                    fileName = event.summaryName,
                    peerName = event.peerName,
                    direction = event.direction,
                    timestampLabel = currentTimestampLabel(),
                    sizeBytes = event.totalBytes,
                    status = TransferStatus.FAILED
                )
                _state.update { s ->
                    s.copy(
                        incomingRequests = s.incomingRequests.filterNot { it.id == event.transferId },
                        activeTransfers = s.activeTransfers.filterNot { it.transferId == event.transferId },
                        transferHistory = listOf(record) + s.transferHistory,
                        statusBannerMessage = friendlyUiError(event.error)
                    )
                }
                stopForegroundIfIdle()
            }
        }
    }

    private fun stopForegroundIfIdle() {
        val list = _state.value.activeTransfers
        if (list.none { it.status.isActive || it.status.isInterrupted }) {
            TransferForegroundService.stop(appContext)
        }
    }

    private fun currentTimestampLabel(): String {
        val fmt = SimpleDateFormat("HH:mm", Locale.getDefault())
        return str(R.string.today_time, fmt.format(Date()))
    }

    private fun friendlyDiscoveryStatus(raw: String, scanning: Boolean): String {
        val lower = raw.lowercase(Locale.US)
        return when {
            "dimatikan" in lower || "disabled" in lower || "nonaktif" in lower ->
                str(R.string.discovery_off)
            scanning -> str(R.string.discovery_scanning)
            else -> str(R.string.discovery_paused)
        }
    }

    private fun friendlyProgressDetail(
        status: TransferStatus,
        direction: TransferDirection,
        peerName: String,
        currentIndex: Int,
        totalFiles: Int
    ): String = when (status) {
        TransferStatus.CONNECTING -> if (direction == TransferDirection.SENT) {
            str(R.string.progress_preparing_send, peerName)
        } else {
            str(R.string.progress_preparing_receive, peerName)
        }
        TransferStatus.WAITING -> str(R.string.progress_waiting_peer, peerName)
        TransferStatus.TRANSFERRING -> when {
            direction == TransferDirection.SENT && totalFiles > 1 ->
                str(R.string.progress_sending_multi, currentIndex, totalFiles)
            direction == TransferDirection.SENT -> str(R.string.progress_sending_single)
            totalFiles > 1 -> str(R.string.progress_receiving_multi, currentIndex, totalFiles)
            else -> str(R.string.progress_receiving_single)
        }
        TransferStatus.PAUSED -> str(R.string.progress_paused)
        TransferStatus.INTERRUPTED -> str(R.string.progress_interrupted)
        TransferStatus.RESUMING -> str(R.string.progress_resuming)
        TransferStatus.VERIFYING -> str(R.string.progress_verifying)
        TransferStatus.COMPLETED -> if (direction == TransferDirection.SENT) {
            str(R.string.progress_done_sent)
        } else {
            str(R.string.progress_done_received)
        }
        TransferStatus.CANCELLED -> str(R.string.progress_cancelled)
        TransferStatus.FAILED -> str(R.string.progress_failed)
    }

    private fun friendlyUiError(raw: String?): String {
        val lower = raw.orEmpty().lowercase(Locale.US)
        val resId = when {
            "permission denied" in lower || "access is denied" in lower || "izin" in lower || "securityexception" in lower ->
                R.string.err_permission
            "connection refused" in lower || "econnrefused" in lower || "tidak dapat terhubung" in lower || "could not connect" in lower ->
                R.string.err_connection_refused
            "timed out" in lower || "timeout" in lower ->
                R.string.err_timeout
            "not found" in lower || "cannot open" in lower || "cannot read" in lower || "tidak dapat membuka" in lower || "tidak ditemukan" in lower ->
                R.string.err_file_not_found
            "already in use" in lower || "eaddrinuse" in lower ->
                R.string.err_port_in_use
            "unreachable" in lower || "enetunreach" in lower || "ehostunreach" in lower ->
                R.string.err_unreachable
            "fingerprint" in lower || "mitm" in lower || "tls" in lower || "ssl" in lower || "handshake" in lower ->
                R.string.err_verify_failed
            "sha-256" in lower || "integrity" in lower || "incomplete" in lower || "tidak cocok" in lower ->
                R.string.err_file_corrupt
            "already exists" in lower || "sudah ada" in lower ->
                R.string.err_already_exists
            "paused" in lower || "dijeda" in lower || "menjeda" in lower ->
                R.string.err_receiver_paused
            "same device" in lower || "perangkat yang sama" in lower ->
                R.string.err_same_device
            "rejected" in lower || "declined" in lower || "ditolak" in lower ->
                R.string.err_rejected
            "cancelled" in lower || "dibatalkan" in lower ->
                R.string.err_cancelled
            "interrupted" in lower || "disconnected" in lower || "closed" in lower || "broken pipe" in lower || "reset" in lower || "eof" in lower ->
                R.string.err_disconnected
            "mdns" in lower || "nsd" in lower || "discovery" in lower ->
                R.string.err_discovery
            "incompatible" in lower || "version" in lower ->
                R.string.err_incompatible
            else -> R.string.err_generic
        }
        return str(resId)
    }

    override fun onCleared() {
        super.onCleared()
        TransferNotificationBridge.onPause = null
        TransferNotificationBridge.onResume = null
        TransferNotificationBridge.onCancel = null
        compositeCancelRegistry.cancelAll()
        for (handle in cancelRegistry.values) {
            handle.cancel()
        }
        cancelRegistry.clear()
        for (offer in pendingOfferHandles.values) {
            offer.decision.complete(IncomingApproval(accepted = false, reason = "Cancelled."))
        }
        pendingOfferHandles.clear()
        mdnsDiscovery.stop()
        tlsServer.stop()
        TransferForegroundService.stop(appContext)
    }
}
