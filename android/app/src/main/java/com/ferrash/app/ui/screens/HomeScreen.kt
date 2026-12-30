package com.ferrash.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.ferrash.app.R
import com.ferrash.app.data.HomeUiState
import com.ferrash.app.settings.lStr
import com.ferrash.app.ui.components.ActiveTransferRow
import com.ferrash.app.ui.components.DeviceListRow
import com.ferrash.app.ui.components.EmptyStatePanel
import com.ferrash.app.ui.components.FerrashDivider
import com.ferrash.app.ui.components.FerrashGlassPanel
import com.ferrash.app.ui.components.FerrashGroupedList
import com.ferrash.app.ui.components.FerrashGroupedRowCard
import com.ferrash.app.ui.components.FerrashIcons
import com.ferrash.app.ui.components.FerrashSectionHeader
import com.ferrash.app.ui.components.ManualConnectDialog
import com.ferrash.app.ui.components.StatusDotLabel
import com.ferrash.app.ui.components.TransferRecordRow
import com.ferrash.app.ui.components.groupedRowShape
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashMonoStyle
import com.ferrash.app.ui.theme.FerrashTheme

/** Halaman Beranda — identitas perangkat ini, perangkat sekitar, transfer aktif, dan riwayat terbaru. */
@Composable
fun HomeScreen(
    uiState: HomeUiState,
    onToggleReceiveReady: (Boolean) -> Unit,
    onRefreshDiscovery: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onConnectManualDevice: (ip: String, port: String) -> String?,
    onSelectAndSendToDevice: (String) -> Unit,
    onCancelTransfer: (String) -> Unit,
    onPauseTransfer: (String) -> Unit = {},
    onResumeTransfer: (String) -> Unit = {},
    onRetryTransferFromBeginning: (String) -> Unit = {},
    onOpenActivity: () -> Unit,
    onOpenHistory: () -> Unit
) {
    val colors = FerrashTheme.colors
    var showManualDialog by remember { mutableStateOf(false) }

    if (showManualDialog) {
        ManualConnectDialog(
            defaultPort = uiState.listenPort,
            onDismiss = { showManualDialog = false },
            onConfirm = onConnectManualDevice
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    ) {
        item(key = "this-device", contentType = "this-device") {
            ThisDeviceCard(
                deviceName = uiState.deviceName,
                ipAddress = uiState.localIpAddress,
                shortCode = uiState.localShortCode,
                listenerActive = uiState.listenerActive,
                receiveReady = uiState.receiveReady,
                onToggleReceiveReady = onToggleReceiveReady
            )
        }

        item(key = "nearby-header", contentType = "section-header") {
            FerrashSectionHeader(
                title = lStr(R.string.home_nearby_devices),
                subtitle = uiState.discoveryStatusText,
                modifier = Modifier.padding(top = 20.dp, bottom = 8.dp),
                trailing = {
                    TextButton(onClick = onOpenDiagnostics, shape = FerrashButtonShape) {
                        Text(
                            text = lStr(R.string.btn_diagnostics),
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                    IconButton(onClick = { showManualDialog = true }, modifier = Modifier.size(40.dp)) {
                        Icon(
                            imageVector = FerrashIcons.AddLink,
                            contentDescription = lStr(R.string.btn_connect_manually),
                            tint = colors.accentText,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    IconButton(onClick = onRefreshDiscovery, modifier = Modifier.size(40.dp)) {
                        Icon(
                            imageVector = FerrashIcons.Refresh,
                            contentDescription = lStr(R.string.btn_refresh),
                            tint = colors.secondaryText,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
            )
        }

        if (uiState.nearbyDevices.isEmpty()) {
            item(key = "nearby-empty", contentType = "empty") {
                EmptyStatePanel(
                    icon = FerrashIcons.Devices,
                    title = lStr(R.string.home_no_devices_title),
                    description = lStr(R.string.home_no_devices_desc),
                    actionLabel = lStr(R.string.btn_connect_manually),
                    onActionClick = { showManualDialog = true }
                )
            }
        } else {
            itemsIndexed(
                items = uiState.nearbyDevices,
                key = { _, device -> "home-dev-${device.id}" },
                contentType = { _, _ -> "device-row" }
            ) { index, device ->
                FerrashGroupedRowCard(
                    index = index,
                    lastIndex = uiState.nearbyDevices.lastIndex
                ) {
                    DeviceListRow(
                        device = device,
                        isSelected = device.id == uiState.selectedTargetDeviceId,
                        isTrusted = device.id in uiState.trustedDeviceIds,
                        onClick = { onSelectAndSendToDevice(device.id) },
                        onQuickSendClick = { onSelectAndSendToDevice(device.id) }
                    )
                }
            }
        }

        val firstActive = uiState.firstActiveTransfer
        if (firstActive != null) {
            item(key = "active-header", contentType = "section-header") {
                FerrashSectionHeader(
                    title = lStr(R.string.home_active_transfers),
                    modifier = Modifier.padding(top = 20.dp, bottom = 8.dp),
                    trailing = {
                        TextButton(onClick = onOpenActivity, shape = FerrashButtonShape) {
                            Text(
                                text = if (uiState.activeTransferCount > 1) {
                                    lStr(R.string.btn_view_all, uiState.activeTransferCount)
                                } else {
                                    lStr(R.string.btn_details)
                                },
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                )
            }
            item(key = "active-preview-${firstActive.transferId}", contentType = "active-row") {
                FerrashGroupedList {
                    ActiveTransferRow(
                        transfer = firstActive,
                        onCancelClick = { onCancelTransfer(firstActive.transferId) },
                        onPauseClick = { onPauseTransfer(firstActive.transferId) },
                        onResumeClick = { onResumeTransfer(firstActive.transferId) },
                        onRetryFromBeginningClick = { onRetryTransferFromBeginning(firstActive.transferId) }
                    )
                }
            }
        }

        item(key = "recent-header", contentType = "section-header") {
            FerrashSectionHeader(
                title = lStr(R.string.home_recent_activity),
                modifier = Modifier.padding(top = 20.dp, bottom = 8.dp),
                trailing = {
                    if (uiState.recentHistory.isNotEmpty()) {
                        TextButton(onClick = onOpenHistory, shape = FerrashButtonShape) {
                            Text(lStr(R.string.nav_history), maxLines = 1, softWrap = false)
                        }
                    }
                }
            )
        }

        if (uiState.recentHistory.isEmpty()) {
            item(key = "recent-empty", contentType = "empty") {
                FerrashGroupedList {
                    Text(
                        text = lStr(R.string.home_no_history),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.secondaryText,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        } else {
            itemsIndexed(
                items = uiState.recentHistory,
                key = { _, record -> "home-hist-${record.id}" },
                contentType = { _, _ -> "history-row" }
            ) { index, record ->
                FerrashGroupedRowCard(
                    index = index,
                    lastIndex = uiState.recentHistory.lastIndex
                ) {
                    TransferRecordRow(record = record)
                }
            }
        }
    }
}

@Composable
private fun ThisDeviceCard(
    deviceName: String,
    ipAddress: String,
    shortCode: String,
    listenerActive: Boolean,
    receiveReady: Boolean,
    onToggleReceiveReady: (Boolean) -> Unit
) {
    val colors = FerrashTheme.colors
    val statusLabel = when {
        !listenerActive -> lStr(R.string.home_status_issue)
        receiveReady -> lStr(R.string.home_status_ready)
        else -> lStr(R.string.home_status_paused)
    }
    val statusColor = when {
        !listenerActive -> colors.error
        receiveReady -> colors.success
        else -> colors.warning
    }
    val hasVerificationCode = shortCode.isNotBlank() && shortCode != "-" && shortCode != "UNVERIFIED"

    FerrashGlassPanel {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = lStr(R.string.home_this_device),
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.secondaryText,
                    maxLines = 1
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = deviceName,
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.primaryText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            StatusDotLabel(label = statusLabel, dotColor = statusColor)
        }

        Spacer(modifier = Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Text(
                    text = ipAddress,
                    style = FerrashMonoStyle,
                    color = colors.accentText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (hasVerificationCode) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = FerrashIcons.Shield,
                            contentDescription = null,
                            tint = colors.secondaryText,
                            modifier = Modifier.size(13.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = lStr(R.string.home_code_badge, shortCode),
                            style = FerrashMonoStyle,
                            color = colors.secondaryText,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                    }
                }
            }
            Spacer(modifier = Modifier.width(12.dp))
            OutlinedButton(
                onClick = { onToggleReceiveReady(!receiveReady) },
                shape = FerrashButtonShape,
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
            ) {
                Text(
                    text = lStr(if (receiveReady) R.string.btn_pause else R.string.btn_resume),
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}
