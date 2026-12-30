package com.ferrash.app.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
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
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import com.ferrash.app.data.SendUiState
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.settings.lStr
import com.ferrash.app.ui.components.DeviceListRow
import com.ferrash.app.ui.components.EmptyStatePanel
import com.ferrash.app.ui.components.FerrashDivider
import com.ferrash.app.ui.components.FerrashGlassPanel
import com.ferrash.app.ui.components.FerrashGroupedRowCard
import com.ferrash.app.ui.components.FerrashIcons
import com.ferrash.app.ui.components.FerrashSectionHeader
import com.ferrash.app.ui.components.ManualConnectDialog
import com.ferrash.app.ui.components.groupedRowShape
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashMonoStyle
import com.ferrash.app.ui.theme.FerrashTheme

/** Halaman Kirim — memilih file lewat SAF, memilih perangkat tujuan, dan mulai mengirim. */
@Composable
fun SendScreen(
    uiState: SendUiState,
    onFilesPicked: (List<Uri>) -> Unit,
    onFolderPicked: (Uri) -> Unit,
    onRemoveFile: (String) -> Unit,
    onClearFiles: () -> Unit,
    onSelectTargetDevice: (String) -> Unit,
    onConnectManualDevice: (ip: String, port: String) -> String?,
    onStartSend: () -> Unit
) {
    val colors = FerrashTheme.colors
    var showManualDialog by remember { mutableStateOf(false) }

    val filePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) onFilesPicked(uris)
    }

    val folderPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri != null) onFolderPicked(uri)
    }

    val selectedTarget = remember(uiState.nearbyDevices, uiState.selectedTargetDeviceId) {
        uiState.nearbyDevices.find { it.id == uiState.selectedTargetDeviceId }
    }
    val canSend = uiState.selectedFiles.isNotEmpty() && selectedTarget != null
    val formattedTotal = remember(uiState.totalSelectedBytes) {
        ProtocolConstants.formatBytes(uiState.totalSelectedBytes)
    }

    if (showManualDialog) {
        ManualConnectDialog(
            defaultPort = uiState.defaultPort,
            onDismiss = { showManualDialog = false },
            onConfirm = onConnectManualDevice
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    ) {
        item(key = "files-header", contentType = "section-header") {
            FerrashSectionHeader(
                title = lStr(R.string.send_step_files),
                subtitle = if (uiState.selectedFiles.isEmpty()) {
                    lStr(R.string.send_step_files_empty)
                } else {
                    lStr(R.string.send_files_summary, uiState.selectedFiles.size, formattedTotal)
                },
                modifier = Modifier.padding(bottom = 8.dp),
                trailing = {
                    if (uiState.selectedFiles.isNotEmpty()) {
                        IconButton(onClick = onClearFiles, modifier = Modifier.size(40.dp)) {
                            Icon(
                                imageVector = FerrashIcons.Delete,
                                contentDescription = lStr(R.string.cd_remove_all_files),
                                tint = colors.secondaryText,
                                modifier = Modifier.size(19.dp)
                            )
                        }
                    }
                    TextButton(
                        onClick = { folderPickerLauncher.launch(null) },
                        shape = FerrashButtonShape
                    ) {
                        Text(lStr(R.string.btn_choose_folder), maxLines = 1, softWrap = false)
                    }
                    TextButton(
                        onClick = { filePickerLauncher.launch(arrayOf("*/*")) },
                        shape = FerrashButtonShape
                    ) {
                        Icon(
                            imageVector = FerrashIcons.Add,
                            contentDescription = null,
                            modifier = Modifier.size(17.dp)
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(lStr(R.string.btn_choose_files), maxLines = 1, softWrap = false)
                    }
                }
            )
        }

        if (uiState.selectedFiles.isEmpty()) {
            item(key = "files-empty", contentType = "empty") {
                EmptyStatePanel(
                    icon = FerrashIcons.FileDoc,
                    title = lStr(R.string.send_no_files_title),
                    description = lStr(R.string.send_no_files_desc),
                    actionLabel = lStr(R.string.btn_choose_files),
                    onActionClick = { filePickerLauncher.launch(arrayOf("*/*")) }
                )
            }
        } else {
            itemsIndexed(
                items = uiState.selectedFiles,
                key = { _, file -> file.id },
                contentType = { _, _ -> "file-row" }
            ) { index, file ->
                val sizeLabel = remember(file.sizeBytes) { ProtocolConstants.formatBytes(file.sizeBytes) }
                FerrashGroupedRowCard(
                    index = index,
                    lastIndex = uiState.selectedFiles.lastIndex
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, end = 6.dp, top = 8.dp, bottom = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = FerrashIcons.FileDoc,
                            contentDescription = null,
                            tint = colors.accentText,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = file.name,
                                style = MaterialTheme.typography.titleSmall,
                                color = colors.primaryText,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = sizeLabel,
                                style = FerrashMonoStyle,
                                color = colors.secondaryText,
                                maxLines = 1
                            )
                        }
                        IconButton(onClick = { onRemoveFile(file.id) }) {
                            Icon(
                                imageVector = FerrashIcons.Close,
                                contentDescription = lStr(R.string.cd_remove_file, file.name),
                                tint = colors.secondaryText,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }
            }
        }

        item(key = "target-header", contentType = "section-header") {
            FerrashSectionHeader(
                title = lStr(R.string.send_step_target),
                subtitle = selectedTarget?.let { lStr(R.string.send_target_selected, it.name) }
                    ?: lStr(R.string.send_target_prompt),
                modifier = Modifier.padding(top = 20.dp, bottom = 8.dp),
                trailing = {
                    IconButton(onClick = { showManualDialog = true }, modifier = Modifier.size(40.dp)) {
                        Icon(
                            imageVector = FerrashIcons.AddLink,
                            contentDescription = lStr(R.string.btn_connect_manually),
                            tint = colors.accentText,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
            )
        }

        if (uiState.nearbyDevices.isEmpty()) {
            item(key = "target-empty", contentType = "empty") {
                EmptyStatePanel(
                    icon = FerrashIcons.Devices,
                    title = lStr(R.string.send_no_target_title),
                    description = lStr(R.string.send_no_target_desc),
                    actionLabel = lStr(R.string.btn_connect_manually),
                    onActionClick = { showManualDialog = true }
                )
            }
        } else {
            itemsIndexed(
                items = uiState.nearbyDevices,
                key = { _, device -> "send-dev-${device.id}" },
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
                        onClick = { onSelectTargetDevice(device.id) }
                    )
                }
            }
        }

        item(key = "review-send", contentType = "review-panel") {
            FerrashGlassPanel(modifier = Modifier.padding(top = 20.dp)) {
                Text(
                    text = lStr(R.string.send_step_review),
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.primaryText
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = if (canSend) {
                        lStr(
                            R.string.send_review_ready,
                            uiState.selectedFiles.size,
                            formattedTotal,
                            selectedTarget!!.name
                        )
                    } else {
                        lStr(R.string.send_review_prompt)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.secondaryText
                )
                Spacer(modifier = Modifier.height(14.dp))
                Button(
                    onClick = onStartSend,
                    enabled = canSend,
                    shape = FerrashButtonShape,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = FerrashIcons.Send,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = if (canSend) {
                            lStr(R.string.btn_send_files_count, uiState.selectedFiles.size, formattedTotal)
                        } else {
                            lStr(R.string.btn_send_files)
                        },
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}
