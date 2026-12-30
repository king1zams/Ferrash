package com.ferrash.app.ui.screens

import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.ferrash.app.R
import com.ferrash.app.data.ReceiveUiState
import com.ferrash.app.domain.ConflictResolution
import com.ferrash.app.domain.IncomingTransferRequest
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.settings.lStr
import com.ferrash.app.settings.labelRes
import com.ferrash.app.ui.components.DeviceTypeIcon
import com.ferrash.app.ui.components.EmptyStatePanel
import com.ferrash.app.ui.components.FerrashChipRow
import com.ferrash.app.ui.components.FerrashDivider
import com.ferrash.app.ui.components.FerrashFilterChip
import com.ferrash.app.ui.components.FerrashGlassPanel
import com.ferrash.app.ui.components.FerrashGroupedList
import com.ferrash.app.ui.components.FerrashIcons
import com.ferrash.app.ui.components.FerrashSectionHeader
import com.ferrash.app.ui.components.FerrashSwitch
import com.ferrash.app.ui.components.StatusDotLabel
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashMonoStyle
import com.ferrash.app.ui.theme.FerrashTheme

/** Halaman Terima — status kesiapan penerima dan antrean permintaan file masuk. */
@Composable
fun ReceiveScreen(
    uiState: ReceiveUiState,
    onToggleReceiveReady: (Boolean) -> Unit,
    onConflictResolutionChange: (requestId: String, ConflictResolution) -> Unit,
    onTrustSenderChange: (requestId: String, Boolean) -> Unit,
    onAcceptRequest: (String) -> Unit,
    onRejectRequest: (String) -> Unit
) {
    val colors = FerrashTheme.colors

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "receiver-status", contentType = "status") {
            FerrashGlassPanel {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        val hasCode = uiState.localShortCode.isNotBlank() &&
                            uiState.localShortCode != "-" &&
                            uiState.localShortCode != "UNVERIFIED"
                        StatusDotLabel(
                            label = lStr(
                                if (uiState.receiveReady) R.string.receive_status_ready
                                else R.string.receive_status_paused
                            ),
                            dotColor = if (uiState.receiveReady) colors.success else colors.warning
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = uiState.deviceName,
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.primaryText,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = if (hasCode) {
                                "${uiState.localIpAddress}  •  ${lStr(R.string.home_code_badge, uiState.localShortCode)}"
                            } else {
                                uiState.localIpAddress
                            },
                            style = FerrashMonoStyle,
                            color = colors.accentText,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    FerrashSwitch(
                        checked = uiState.receiveReady,
                        onCheckedChange = onToggleReceiveReady
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))
                FerrashDivider()
                Spacer(modifier = Modifier.height(10.dp))

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = FerrashIcons.Folder,
                        contentDescription = null,
                        tint = colors.secondaryText,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = lStr(R.string.receive_folder_label, uiState.receiveFolderLabel),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.secondaryText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        item(key = "incoming-header", contentType = "section-header") {
            FerrashSectionHeader(
                title = lStr(R.string.receive_incoming_title),
                subtitle = lStr(
                    if (uiState.autoAcceptEnabled) R.string.receive_incoming_sub_auto
                    else R.string.receive_incoming_sub
                ),
                modifier = Modifier.padding(top = 6.dp)
            )
        }

        if (uiState.incomingRequests.isEmpty()) {
            item(key = "incoming-empty", contentType = "empty") {
                EmptyStatePanel(
                    icon = FerrashIcons.Receive,
                    title = lStr(R.string.receive_empty_title),
                    description = lStr(R.string.receive_empty_desc)
                )
            }
        } else {
            items(
                items = uiState.incomingRequests,
                key = { it.id },
                contentType = { "request" }
            ) { request ->
                IncomingRequestPanel(
                    request = request,
                    onConflictSelected = { resolution -> onConflictResolutionChange(request.id, resolution) },
                    onTrustSenderChanged = { trust -> onTrustSenderChange(request.id, trust) },
                    onAccept = { onAcceptRequest(request.id) },
                    onReject = { onRejectRequest(request.id) }
                )
            }
        }
    }
}

@Composable
private fun IncomingRequestPanel(
    request: IncomingTransferRequest,
    onConflictSelected: (ConflictResolution) -> Unit,
    onTrustSenderChanged: (Boolean) -> Unit,
    onAccept: () -> Unit,
    onReject: () -> Unit
) {
    val colors = FerrashTheme.colors
    val formattedTotal = remember(request.totalBytes) { ProtocolConstants.formatBytes(request.totalBytes) }

    FerrashGroupedList {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                DeviceTypeIcon(deviceType = request.senderType, isHighlighted = true)
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = request.senderName,
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.primaryText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = request.senderIp,
                        style = FerrashMonoStyle,
                        color = colors.secondaryText,
                        maxLines = 1
                    )
                    if (request.senderFingerprintShort.isNotBlank() &&
                        request.senderFingerprintShort != "UNVERIFIED"
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = FerrashIcons.Shield,
                                contentDescription = null,
                                tint = colors.accentText,
                                modifier = Modifier.size(13.dp)
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(
                                text = lStr(R.string.receive_code_label, request.senderFingerprintShort),
                                style = FerrashMonoStyle,
                                color = colors.accentText,
                                maxLines = 1
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            FerrashDivider()
            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = lStr(R.string.receive_files_total, request.fileCount, formattedTotal),
                style = MaterialTheme.typography.labelMedium,
                color = colors.secondaryText
            )
            Spacer(modifier = Modifier.height(6.dp))

            request.files.forEach { file ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 3.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = file.name,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.primaryText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = ProtocolConstants.formatBytes(file.sizeBytes),
                        style = FerrashMonoStyle,
                        color = colors.secondaryText,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }

            if (request.hasConflicts) {
                Spacer(modifier = Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.Top) {
                    Icon(
                        imageVector = FerrashIcons.Warning,
                        contentDescription = null,
                        tint = colors.warning,
                        modifier = Modifier
                            .padding(top = 1.dp)
                            .size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = lStr(
                            R.string.receive_conflict_warning,
                            request.conflictingFiles.size,
                            request.conflictingFiles.first()
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.warning,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(modifier = Modifier.height(8.dp))
                FerrashChipRow {
                    ConflictResolution.entries.forEach { option ->
                        FerrashFilterChip(
                            selected = request.selectedConflictResolution == option,
                            label = lStr(option.labelRes()),
                            onClick = { onConflictSelected(option) }
                        )
                    }
                }
            }

            // Opsi eksplisit Percayai perangkat ini (hanya bila pengirim terautentikasi TLS)
            if (request.isSenderAuthenticated) {
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onTrustSenderChanged(!request.trustSender) }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = request.trustSender,
                        onCheckedChange = onTrustSenderChanged
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = lStr(R.string.receive_trust_checkbox),
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.primaryText
                        )
                        Text(
                            text = lStr(R.string.receive_trust_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.secondaryText
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(14.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onReject,
                    shape = FerrashButtonShape,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(FerrashIcons.Close, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(lStr(R.string.btn_decline), maxLines = 1, softWrap = false)
                }
                Button(
                    onClick = onAccept,
                    shape = FerrashButtonShape,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(FerrashIcons.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(lStr(R.string.btn_accept), maxLines = 1, softWrap = false)
                }
            }
        }
    }
}
