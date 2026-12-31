package com.ferrash.app.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.ferrash.app.R
import com.ferrash.app.data.SettingsUiState
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.Device
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.network.PairingPayload
import com.ferrash.app.network.QrCodeEncoder
import com.ferrash.app.settings.AppLanguage
import com.ferrash.app.settings.ThemeMode
import com.ferrash.app.settings.descriptionRes
import com.ferrash.app.settings.lStr
import com.ferrash.app.settings.labelRes
import com.ferrash.app.ui.components.DeviceTypeIcon
import com.ferrash.app.ui.components.FerrashChipRow
import com.ferrash.app.ui.components.FerrashDivider
import com.ferrash.app.ui.components.FerrashFilterChip
import com.ferrash.app.ui.components.FerrashGroupedList
import com.ferrash.app.ui.components.FerrashSectionHeader
import com.ferrash.app.ui.components.FerrashSwitch
import com.ferrash.app.ui.components.QrScannerDialog
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashMonoStyle
import com.ferrash.app.ui.theme.FerrashPanelShape
import com.ferrash.app.ui.theme.FerrashTheme

/**
 * Halaman Pengaturan — identitas perangkat, bahasa (ID/EN), Penerimaan Otomatis + Perangkat tepercaya,
 * tampilan, jaringan Wi-Fi, penyimpanan, dan informasi aplikasi.
 */
@Composable
fun SettingsScreen(
    uiState: SettingsUiState,
    onRenameDevice: (String) -> String?,
    onLanguageChange: (AppLanguage) -> Unit,
    onAutoAcceptToggle: (Boolean) -> Unit,
    onTrustDevice: (String) -> Unit,
    onPairWithQrCode: (String) -> String?,
    onRemoveTrustedDevice: (String) -> Unit,
    onUpdatePort: (String) -> String?,
    onThemeModeChange: (ThemeMode) -> Unit,
    onDiscoveryToggle: (Boolean) -> Unit,
    onReceiveReadyToggle: (Boolean) -> Unit,
    onDefaultConflictChange: (ConflictResolution) -> Unit,
    onSelectCustomFolder: (Uri?) -> Unit,
    onResetIdentity: () -> Unit = {},
    onRemoveLegacyPlaintext: () -> Unit = {}
) {
    val colors = FerrashTheme.colors
    val settings = uiState.settings

    var showRenameDialog by remember { mutableStateOf(false) }
    var showPortDialog by remember { mutableStateOf(false) }
    var pendingTrustDevice by remember { mutableStateOf<Device?>(null) }
    var showMyQrDialog by remember { mutableStateOf(false) }
    var showPairCodeDialog by remember { mutableStateOf(false) }
    var showQrScannerDialog by remember { mutableStateOf(false) }
    var showResetIdentityConfirmDialog by remember { mutableStateOf(false) }
    var pairCodeDraft by remember { mutableStateOf("") }
    var pairCodeInitialError by remember { mutableStateOf<String?>(null) }
    val clipboard = LocalClipboardManager.current

    val folderPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { treeUri ->
        if (treeUri != null) onSelectCustomFolder(treeUri)
    }

    if (showRenameDialog) {
        SingleValueEditDialog(
            title = lStr(R.string.dialog_rename_title),
            label = lStr(R.string.dialog_rename_label),
            initialValue = settings.deviceName,
            helperText = lStr(R.string.dialog_rename_helper),
            numeric = false,
            onDismiss = { showRenameDialog = false },
            onSave = onRenameDevice
        )
    }

    pendingTrustDevice?.let { peer ->
        val peerFp = peer.certFingerprint
        if (peerFp != null) {
            AlertDialog(
                onDismissRequest = { pendingTrustDevice = null },
                shape = FerrashPanelShape,
                containerColor = colors.surface,
                title = {
                    Text(
                        text = lStr(R.string.dlg_pairing_confirm_title),
                        color = colors.primaryText
                    )
                },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "${peer.name} • ${lStr(peer.deviceType.labelRes())}",
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.primaryText
                        )
                        Text(
                            text = lStr(R.string.dlg_pairing_confirm_desc),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.secondaryText
                        )
                        Text(
                            text = "${lStr(R.string.dlg_pairing_local_code)}: ${uiState.localShortCode}",
                            style = FerrashMonoStyle,
                            color = colors.accentText
                        )
                        Text(
                            text = lStr(R.string.dlg_pairing_peer_fp),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.secondaryText
                        )
                        Text(
                            text = "${peer.shortFingerprint}\n${ProtocolConstants.formatFullFingerprint(peerFp)}",
                            style = FerrashMonoStyle,
                            color = colors.success
                        )
                    }
                },
                confirmButton = {
                    Button(
                        onClick = {
                            onTrustDevice(peer.id)
                            pendingTrustDevice = null
                        },
                        shape = FerrashButtonShape
                    ) {
                        Text(lStr(R.string.btn_verify_and_trust))
                    }
                },
                dismissButton = {
                    TextButton(
                        onClick = { pendingTrustDevice = null },
                        shape = FerrashButtonShape
                    ) {
                        Text(lStr(R.string.btn_cancel))
                    }
                }
            )
        }
    }

    if (showMyQrDialog && uiState.localPairingUri.isNotBlank()) {
        val qrMatrix = remember(uiState.localPairingUri) {
            QrCodeEncoder.encode(uiState.localPairingUri)
        }
        AlertDialog(
            onDismissRequest = { showMyQrDialog = false },
            shape = FerrashPanelShape,
            containerColor = colors.surface,
            title = { Text(lStr(R.string.dlg_my_qr_title), color = colors.primaryText) },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = lStr(R.string.dlg_my_qr_desc),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.secondaryText
                    )
                    if (qrMatrix != null) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(Color.White)
                                .padding(12.dp)
                        ) {
                            Canvas(modifier = Modifier.size(196.dp)) {
                                val cell = size.width / qrMatrix.size.toFloat()
                                val dark = Color(0xFF12141A)
                                for (y in 0 until qrMatrix.size) {
                                    for (x in 0 until qrMatrix.size) {
                                        if (qrMatrix.get(x, y)) {
                                            drawRect(
                                                color = dark,
                                                topLeft = Offset(x * cell, y * cell),
                                                size = Size(cell + 0.5f, cell + 0.5f)
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Text(
                        text = "${settings.deviceName} • ${uiState.localShortCode}",
                        style = FerrashMonoStyle,
                        color = colors.accentText
                    )
                    Text(
                        text = ProtocolConstants.formatFullFingerprint(uiState.localCertFingerprint),
                        style = FerrashMonoStyle,
                        color = colors.secondaryText
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = { showMyQrDialog = false },
                    shape = FerrashButtonShape
                ) {
                    Text(lStr(R.string.btn_done))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { clipboard.setText(AnnotatedString(uiState.localPairingUri)) },
                    shape = FerrashButtonShape
                ) {
                    Text(lStr(R.string.btn_copy_pairing_code))
                }
            }
        )
    }

    if (showQrScannerDialog) {
        QrScannerDialog(
            onQrScanned = { scannedUri ->
                showQrScannerDialog = false
                val err = onPairWithQrCode(scannedUri)
                if (err != null) {
                    pairCodeDraft = scannedUri
                    pairCodeInitialError = err
                    showPairCodeDialog = true
                }
            },
            onDismiss = { showQrScannerDialog = false }
        )
    }

    if (showPairCodeDialog) {
        var codeInput by remember(pairCodeDraft) { mutableStateOf(pairCodeDraft) }
        var pairError by remember(pairCodeInitialError) { mutableStateOf(pairCodeInitialError) }
        val preview = remember(codeInput) {
            if (codeInput.isBlank()) null else PairingPayload.parseUri(codeInput)
        }
        AlertDialog(
            onDismissRequest = {
                showPairCodeDialog = false
                pairCodeDraft = ""
                pairCodeInitialError = null
            },
            shape = FerrashPanelShape,
            containerColor = colors.surface,
            title = { Text(lStr(R.string.dlg_pair_code_title), color = colors.primaryText) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = lStr(R.string.dlg_pair_code_desc),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.secondaryText
                    )
                    Button(
                        onClick = {
                            showPairCodeDialog = false
                            showQrScannerDialog = true
                        },
                        shape = FerrashButtonShape,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(lStr(R.string.btn_scan_qr_camera))
                    }
                    OutlinedTextField(
                        value = codeInput,
                        onValueChange = {
                            codeInput = it
                            pairError = null
                        },
                        singleLine = false,
                        maxLines = 3,
                        placeholder = { Text("ferrash://pair?v=1&id=...&fp=...") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    preview?.onSuccess { p ->
                        Text(
                            text = "${p.deviceName} • ${ProtocolConstants.formatShortFingerprint(p.certFingerprint)}",
                            style = FerrashMonoStyle,
                            color = colors.success
                        )
                    }?.onFailure { err ->
                        Text(
                            text = err.message ?: lStr(R.string.err_pair_code_invalid),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.error
                        )
                    }
                    if (pairError != null) {
                        Text(
                            text = pairError!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.error
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = preview?.isSuccess == true,
                    onClick = {
                        val err = onPairWithQrCode(codeInput)
                        if (err != null) {
                            pairError = err
                        } else {
                            showPairCodeDialog = false
                        }
                    },
                    shape = FerrashButtonShape
                ) {
                    Text(lStr(R.string.btn_verify_and_trust))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showPairCodeDialog = false },
                    shape = FerrashButtonShape
                ) {
                    Text(lStr(R.string.btn_cancel))
                }
            }
        )
    }

    if (showResetIdentityConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showResetIdentityConfirmDialog = false },
            shape = FerrashPanelShape,
            containerColor = colors.surface,
            title = {
                Text(
                    text = lStr(R.string.dlg_reset_identity_title),
                    color = colors.primaryText
                )
            },
            text = {
                Text(
                    text = lStr(R.string.dlg_reset_identity_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.secondaryText
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showResetIdentityConfirmDialog = false
                        onResetIdentity()
                    },
                    shape = FerrashButtonShape
                ) {
                    Text(lStr(R.string.btn_reset_identity_confirm))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showResetIdentityConfirmDialog = false },
                    shape = FerrashButtonShape
                ) {
                    Text(lStr(R.string.btn_cancel))
                }
            }
        )
    }

    if (showPortDialog) {
        SingleValueEditDialog(
            title = lStr(R.string.dialog_port_title),
            label = lStr(R.string.dialog_port_label),
            initialValue = settings.port.toString(),
            helperText = lStr(R.string.dialog_port_helper, ProtocolConstants.DEFAULT_PORT),
            numeric = true,
            onDismiss = { showPortDialog = false },
            onSave = onUpdatePort
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp)
    ) {
        // 1. Umum (Nama perangkat, Kode verifikasi, Bahasa)
        item(key = "general", contentType = "group") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FerrashSectionHeader(title = lStr(R.string.settings_general))
                FerrashGroupedList {
                    SettingsClickRow(
                        title = lStr(R.string.settings_device_name),
                        subtitle = settings.deviceName,
                        trailingText = lStr(R.string.btn_edit),
                        onClick = { showRenameDialog = true }
                    )
                    if (uiState.localShortCode.isNotBlank() &&
                        uiState.localShortCode != "-" &&
                        uiState.localShortCode != "UNVERIFIED"
                    ) {
                        FerrashDivider()
                        SettingsInfoRow(
                            title = lStr(R.string.settings_verification_code),
                            subtitle = uiState.localShortCode,
                            monospace = true
                        )
                    }
                    if (uiState.identityStorageWarning != null) {
                        FerrashDivider()
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = uiState.identityStorageWarning,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.error
                            )
                            if (uiState.hasLegacyPlaintextCoexisting) {
                                Button(
                                    onClick = onRemoveLegacyPlaintext,
                                    shape = FerrashButtonShape
                                ) {
                                    Text(lStr(R.string.btn_delete_legacy_plaintext))
                                }
                            }
                            if (uiState.identityNeedsRecovery) {
                                Button(
                                    onClick = { showResetIdentityConfirmDialog = true },
                                    shape = FerrashButtonShape
                                ) {
                                    Text(lStr(R.string.btn_reset_identity))
                                }
                            }
                        }
                    }
                    FerrashDivider()
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text(
                            text = lStr(R.string.settings_language),
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.primaryText
                        )
                        Text(
                            text = lStr(R.string.settings_language_desc),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.secondaryText
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        FerrashChipRow {
                            AppLanguage.entries.forEach { lang ->
                                FerrashFilterChip(
                                    selected = settings.language == lang,
                                    label = lang.displayName,
                                    onClick = { onLanguageChange(lang) }
                                )
                            }
                        }
                    }
                }
            }
        }

        // 2. Penerimaan Otomatis / Auto Accept + Perangkat tepercaya
        item(key = "auto-accept", contentType = "group") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FerrashSectionHeader(title = lStr(R.string.settings_auto_accept))
                FerrashGroupedList {
                    SettingsToggleRow(
                        title = lStr(R.string.settings_auto_accept_toggle),
                        subtitle = lStr(R.string.settings_auto_accept_desc),
                        checked = settings.autoAcceptEnabled,
                        onCheckedChange = onAutoAcceptToggle
                    )
                    FerrashDivider()
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text(
                            text = lStr(R.string.settings_trusted_devices),
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.primaryText
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        FerrashChipRow {
                            if (uiState.localPairingUri.isNotBlank()) {
                                FerrashFilterChip(
                                    selected = false,
                                    label = lStr(R.string.btn_my_pairing_qr),
                                    onClick = { showMyQrDialog = true }
                                )
                            }
                            FerrashFilterChip(
                                selected = false,
                                label = lStr(R.string.btn_scan_qr_camera),
                                onClick = { showQrScannerDialog = true }
                            )
                            FerrashFilterChip(
                                selected = false,
                                label = lStr(R.string.btn_pair_via_qr),
                                onClick = {
                                    pairCodeDraft = ""
                                    pairCodeInitialError = null
                                    showPairCodeDialog = true
                                }
                            )
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        if (uiState.trustedDevices.isEmpty()) {
                            Text(
                                text = lStr(R.string.settings_trusted_empty),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.secondaryText
                            )
                        } else {
                            uiState.trustedDevices.forEachIndexed { idx, trusted ->
                                if (idx > 0) {
                                    Spacer(modifier = Modifier.height(6.dp))
                                    FerrashDivider()
                                    Spacer(modifier = Modifier.height(6.dp))
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    DeviceTypeIcon(deviceType = trusted.deviceType, isHighlighted = true)
                                    Spacer(modifier = Modifier.width(10.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = trusted.deviceName,
                                            style = MaterialTheme.typography.titleSmall,
                                            color = colors.primaryText,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = "${lStr(trusted.deviceType.labelRes())} • ${lStr(R.string.trusted_status_badge)} • ${lStr(R.string.home_code_badge, trusted.shortCode)}",
                                            style = FerrashMonoStyle,
                                            color = colors.secondaryText,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    Spacer(modifier = Modifier.width(8.dp))
                                    TextButton(
                                        onClick = { onRemoveTrustedDevice(trusted.deviceId) },
                                        shape = FerrashButtonShape
                                    ) {
                                        Text(
                                            text = lStr(R.string.btn_remove),
                                            color = colors.error,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                    }
                                }
                            }
                        }

                        if (uiState.trustableDevices.isNotEmpty()) {
                            Spacer(modifier = Modifier.height(10.dp))
                            FerrashDivider()
                            Spacer(modifier = Modifier.height(10.dp))
                            Text(
                                text = lStr(R.string.settings_trust_available),
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.secondaryText
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            uiState.trustableDevices.forEach { dev ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    DeviceTypeIcon(deviceType = dev.deviceType, isHighlighted = false)
                                    Spacer(modifier = Modifier.width(10.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = dev.name,
                                            style = MaterialTheme.typography.titleSmall,
                                            color = colors.primaryText,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = "${lStr(dev.deviceType.labelRes())} • ${lStr(R.string.home_code_badge, dev.shortFingerprint)}",
                                            style = FerrashMonoStyle,
                                            color = colors.secondaryText,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    Spacer(modifier = Modifier.width(8.dp))
                                    TextButton(
                                        onClick = { pendingTrustDevice = dev },
                                        shape = FerrashButtonShape
                                    ) {
                                        Text(
                                            text = lStr(R.string.btn_trust),
                                            color = colors.accentText,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Tampilan
        item(key = "appearance", contentType = "group") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FerrashSectionHeader(
                    title = lStr(R.string.settings_appearance),
                    subtitle = lStr(R.string.settings_appearance_sub)
                )
                FerrashGroupedList {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text(
                            text = lStr(R.string.settings_theme),
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.primaryText
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        FerrashChipRow {
                            ThemeMode.entries.forEach { mode ->
                                FerrashFilterChip(
                                    selected = settings.themeMode == mode,
                                    label = lStr(mode.labelRes()),
                                    onClick = { onThemeModeChange(mode) }
                                )
                            }
                        }
                    }
                }
            }
        }

        // 4. Jaringan Wi-Fi
        item(key = "network", contentType = "group") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FerrashSectionHeader(title = lStr(R.string.settings_network))
                FerrashGroupedList {
                    SettingsToggleRow(
                        title = lStr(R.string.settings_auto_discover),
                        subtitle = lStr(R.string.settings_auto_discover_desc),
                        checked = settings.discoveryEnabled,
                        onCheckedChange = onDiscoveryToggle
                    )
                    FerrashDivider()
                    SettingsToggleRow(
                        title = lStr(R.string.settings_ready_receive),
                        subtitle = lStr(R.string.settings_ready_receive_desc),
                        checked = settings.receiveReady,
                        onCheckedChange = onReceiveReadyToggle
                    )
                    FerrashDivider()
                    SettingsClickRow(
                        title = lStr(R.string.settings_port),
                        subtitle = lStr(
                            if (uiState.listenerActive) R.string.settings_port_status_active
                            else R.string.settings_port_status_inactive,
                            settings.port
                        ),
                        trailingText = lStr(R.string.btn_edit),
                        onClick = { showPortDialog = true }
                    )
                }
            }
        }

        // 5. Penyimpanan & pengiriman
        item(key = "storage", contentType = "group") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FerrashSectionHeader(title = lStr(R.string.settings_storage))
                FerrashGroupedList {
                    SettingsClickRow(
                        title = lStr(R.string.settings_save_folder),
                        subtitle = settings.receiveFolderLabel,
                        trailingText = lStr(R.string.btn_choose),
                        onClick = { folderPickerLauncher.launch(null) }
                    )
                    if (settings.receiveFolderTreeUri != null) {
                        FerrashDivider()
                        SettingsClickRow(
                            title = lStr(R.string.settings_reset_folder),
                            subtitle = lStr(R.string.settings_reset_folder_desc),
                            trailingText = lStr(R.string.btn_reset),
                            onClick = { onSelectCustomFolder(null) }
                        )
                    }
                    FerrashDivider()
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text(
                            text = lStr(R.string.settings_duplicate_title),
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.primaryText
                        )
                        Text(
                            text = lStr(settings.defaultConflictResolution.descriptionRes()),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.secondaryText
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        FerrashChipRow {
                            ConflictResolution.entries.forEach { resolution ->
                                FerrashFilterChip(
                                    selected = settings.defaultConflictResolution == resolution,
                                    label = lStr(resolution.labelRes()),
                                    onClick = { onDefaultConflictChange(resolution) }
                                )
                            }
                        }
                    }
                }
            }
        }

        // 6. Tentang
        item(key = "about", contentType = "group") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FerrashSectionHeader(title = lStr(R.string.settings_about))
                FerrashGroupedList {
                    SettingsInfoRow(
                        title = ProtocolConstants.APP_NAME,
                        subtitle = lStr(R.string.settings_version, ProtocolConstants.APP_VERSION)
                    )
                    FerrashDivider()
                    SettingsInfoRow(
                        title = lStr(R.string.settings_about_title),
                        subtitle = lStr(R.string.settings_about_desc)
                    )
                }
            }
        }
    }
}

@Composable
private fun SettingsClickRow(
    title: String,
    subtitle: String,
    trailingText: String,
    onClick: () -> Unit
) {
    val colors = FerrashTheme.colors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = colors.primaryText
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = colors.secondaryText,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(modifier = Modifier.width(12.dp))
        Text(
            text = trailingText,
            style = MaterialTheme.typography.labelMedium,
            color = colors.accentText,
            maxLines = 1,
            softWrap = false
        )
    }
}

@Composable
private fun SettingsToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    val colors = FerrashTheme.colors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = colors.primaryText
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = colors.secondaryText
            )
        }
        Spacer(modifier = Modifier.width(12.dp))
        FerrashSwitch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun SettingsInfoRow(
    title: String,
    subtitle: String,
    monospace: Boolean = false
) {
    val colors = FerrashTheme.colors
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            color = colors.primaryText
        )
        Text(
            text = subtitle,
            style = if (monospace) FerrashMonoStyle else MaterialTheme.typography.bodySmall,
            color = colors.secondaryText
        )
    }
}

@Composable
private fun SingleValueEditDialog(
    title: String,
    label: String,
    initialValue: String,
    helperText: String,
    numeric: Boolean,
    onDismiss: () -> Unit,
    onSave: (String) -> String?
) {
    val colors = FerrashTheme.colors
    var draft by remember { mutableStateOf(initialValue) }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surface,
        shape = FerrashPanelShape,
        title = { Text(title, style = MaterialTheme.typography.titleMedium) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = helperText,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.secondaryText
                )
                OutlinedTextField(
                    value = draft,
                    onValueChange = {
                        draft = it
                        error = null
                    },
                    label = { Text(label) },
                    singleLine = true,
                    keyboardOptions = if (numeric) {
                        KeyboardOptions(keyboardType = KeyboardType.Number)
                    } else {
                        KeyboardOptions.Default
                    },
                    modifier = Modifier.fillMaxWidth()
                )
                error?.let { message ->
                    Text(text = message, style = MaterialTheme.typography.bodySmall, color = colors.error)
                }
            }
        },
        confirmButton = {
            Button(
                shape = FerrashButtonShape,
                onClick = {
                    val validationError = onSave(draft)
                    if (validationError == null) onDismiss() else error = validationError
                }
            ) { Text(lStr(R.string.btn_save)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, shape = FerrashButtonShape) {
                Text(lStr(R.string.btn_cancel))
            }
        }
    )
}
