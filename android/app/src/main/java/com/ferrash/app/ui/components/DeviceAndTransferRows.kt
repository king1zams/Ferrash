package com.ferrash.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import com.ferrash.app.R
import com.ferrash.app.domain.ActiveTransfer
import com.ferrash.app.domain.Device
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.domain.TransferDirection
import com.ferrash.app.domain.TransferRecord
import com.ferrash.app.settings.lStr
import com.ferrash.app.settings.labelRes
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashMonoStyle
import com.ferrash.app.ui.theme.FerrashNumericStyle
import com.ferrash.app.ui.theme.FerrashPanelShape
import com.ferrash.app.ui.theme.FerrashTheme
import java.util.Locale

/** Satu baris perangkat untuk Beranda & Kirim (stabil, anti teks vertikal, ringan saat scroll). */
@Composable
fun DeviceListRow(
    device: Device,
    isSelected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    isTrusted: Boolean = false,
    onQuickSendClick: (() -> Unit)? = null
) {
    val colors = FerrashTheme.colors
    val typeLabel = lStr(device.deviceType.labelRes())
    val statusLabel = lStr(device.status.labelRes())
    val detailText = remember(device.ipAddress, typeLabel) {
        buildAnnotatedString {
            withStyle(SpanStyle(fontFamily = FontFamily.Monospace)) { append(device.ipAddress) }
            append("  •  ")
            append(typeLabel)
        }
    }

    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(if (isSelected) colors.accentSoft else colors.surface)
            .drawBehind {
                if (isSelected) {
                    drawRect(colors.accent, size = Size(3.dp.toPx(), size.height))
                }
            }
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        DeviceTypeIcon(deviceType = device.deviceType, isHighlighted = isSelected)

        Spacer(modifier = Modifier.width(12.dp))

        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = device.name,
                    style = MaterialTheme.typography.titleSmall,
                    color = colors.primaryText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                if (isTrusted) {
                    Spacer(modifier = Modifier.width(6.dp))
                    StatusBadge(label = lStr(R.string.badge_trusted), color = colors.success)
                }
            }
            Text(
                text = detailText,
                style = MaterialTheme.typography.bodySmall,
                color = colors.secondaryText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Spacer(modifier = Modifier.width(8.dp))

        StatusBadge(
            label = statusLabel,
            color = connectionStatusColor(device.status)
        )

        if (onQuickSendClick != null) {
            IconButton(
                onClick = onQuickSendClick,
                modifier = Modifier.size(36.dp)
            ) {
                Icon(
                    imageVector = FerrashIcons.Send,
                    contentDescription = lStr(R.string.cd_send_to_device, device.name),
                    tint = colors.accentText,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

/** Baris monitor transfer aktif dengan progress bar zero-relayout dan aksi Resume/Retry/Cancel. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ActiveTransferRow(
    transfer: ActiveTransfer,
    onCancelClick: () -> Unit,
    modifier: Modifier = Modifier,
    onPauseClick: (() -> Unit)? = null,
    onResumeClick: (() -> Unit)? = null,
    onRetryFromBeginningClick: (() -> Unit)? = null
) {
    val colors = FerrashTheme.colors
    val statusColor = transferStatusColor(transfer.status)
    val percent = (transfer.progressFraction * 100f).toInt()
    val directionIcon = if (transfer.direction == TransferDirection.SENT) {
        FerrashIcons.ArrowUp
    } else {
        FerrashIcons.ArrowDown
    }
    val directionDesc = lStr(transfer.direction.labelRes())
    val statusLabel = lStr(transfer.status.labelRes(transfer.direction))

    val bytesLabel = remember(transfer.transferredBytes, transfer.totalBytes) {
        "${ProtocolConstants.formatBytes(transfer.transferredBytes)} / ${ProtocolConstants.formatBytes(transfer.totalBytes)}"
    }
    val etaText = transfer.etaSeconds?.let { lStr(R.string.eta_remaining, ProtocolConstants.formatEta(it)) }
    val speedLabel = remember(transfer.speedMbPerSec, etaText) {
        val parts = mutableListOf<String>()
        if (transfer.speedMbPerSec > 0.05f) {
            parts.add(String.format(Locale.US, "%.1f MB/s", transfer.speedMbPerSec))
        }
        if (etaText != null) parts.add(etaText)
        parts.joinToString("  •  ")
    }
    val peerPart = if (transfer.direction == TransferDirection.SENT) {
        lStr(R.string.peer_to, transfer.peerName)
    } else {
        lStr(R.string.peer_from, transfer.peerName)
    }
    val subtitleText = if (transfer.totalFiles > 1) {
        "$peerPart • ${lStr(R.string.file_index_of, transfer.currentFileIndex, transfer.totalFiles)}"
    } else {
        peerPart
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = directionIcon,
                contentDescription = directionDesc,
                tint = statusColor,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = transfer.fileName,
                    style = MaterialTheme.typography.titleSmall,
                    color = colors.primaryText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitleText,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.secondaryText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            StatusBadge(label = statusLabel, color = statusColor)
            if (transfer.direction == TransferDirection.SENT &&
                (transfer.status == com.ferrash.app.domain.TransferStatus.TRANSFERRING ||
                    transfer.status == com.ferrash.app.domain.TransferStatus.RESUMING) &&
                onPauseClick != null
            ) {
                IconButton(onClick = onPauseClick, modifier = Modifier.size(32.dp)) {
                    Icon(
                        imageVector = FerrashIcons.Pause,
                        contentDescription = lStr(R.string.cd_pause_transfer),
                        tint = colors.accentText,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
            if (transfer.status.isActive) {
                IconButton(onClick = onCancelClick, modifier = Modifier.size(32.dp)) {
                    Icon(
                        imageVector = FerrashIcons.Close,
                        contentDescription = lStr(R.string.cd_cancel_transfer),
                        tint = colors.secondaryText,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        FerrashProgressBar(progress = transfer.progressFraction, color = statusColor)

        Spacer(modifier = Modifier.height(6.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = bytesLabel,
                style = FerrashNumericStyle,
                color = colors.secondaryText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "$percent%",
                style = FerrashNumericStyle,
                color = colors.primaryText,
                maxLines = 1,
                softWrap = false
            )
        }
        if (speedLabel.isNotEmpty()) {
            Text(
                text = speedLabel,
                style = FerrashNumericStyle,
                color = colors.secondaryText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        if (!transfer.detailMessage.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = transfer.detailMessage,
                style = MaterialTheme.typography.labelSmall,
                color = colors.secondaryText,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }

        if (transfer.status.isInterrupted) {
            Spacer(modifier = Modifier.height(10.dp))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (transfer.canResume && onResumeClick != null) {
                    Button(
                        onClick = onResumeClick,
                        shape = FerrashButtonShape,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = lStr(R.string.btn_resume_transfer),
                            style = MaterialTheme.typography.labelMedium,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
                if (onRetryFromBeginningClick != null && transfer.direction == TransferDirection.SENT) {
                    OutlinedButton(
                        onClick = onRetryFromBeginningClick,
                        shape = FerrashButtonShape,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = lStr(R.string.btn_retry_from_beginning),
                            style = MaterialTheme.typography.labelMedium,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
                TextButton(
                    onClick = onCancelClick,
                    shape = FerrashButtonShape,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = lStr(R.string.btn_cancel),
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.error,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}

/** Satu baris riwayat transfer, dipakai bersama oleh Beranda dan Riwayat. */
@Composable
fun TransferRecordRow(
    record: TransferRecord,
    modifier: Modifier = Modifier
) {
    val colors = FerrashTheme.colors
    val statusColor = transferStatusColor(record.status)
    val directionIcon = if (record.direction == TransferDirection.SENT) {
        FerrashIcons.ArrowUp
    } else {
        FerrashIcons.ArrowDown
    }
    val directionLabel = lStr(record.direction.labelRes())
    val statusLabel = lStr(record.status.labelRes())
    val formattedSize = remember(record.sizeBytes) { ProtocolConstants.formatBytes(record.sizeBytes) }

    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = directionIcon,
            contentDescription = directionLabel,
            tint = statusColor,
            modifier = Modifier.size(18.dp)
        )
        Spacer(modifier = Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = record.fileName,
                style = MaterialTheme.typography.titleSmall,
                color = colors.primaryText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "$directionLabel • ${record.peerName} • ${record.timestampLabel}",
                style = MaterialTheme.typography.bodySmall,
                color = colors.secondaryText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(modifier = Modifier.width(8.dp))
        Column(horizontalAlignment = Alignment.End) {
            StatusBadge(label = statusLabel, color = statusColor)
            Text(
                text = formattedSize,
                style = FerrashMonoStyle,
                color = colors.secondaryText,
                maxLines = 1,
                softWrap = false,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
    }
}

/** Dialog koneksi manual berbasis IP & Port. */
@Composable
fun ManualConnectDialog(
    defaultPort: Int,
    onDismiss: () -> Unit,
    onConfirm: (ip: String, port: String) -> String?
) {
    val colors = FerrashTheme.colors
    var ipText by remember { mutableStateOf("192.168.1.") }
    var portText by remember { mutableStateOf(defaultPort.toString()) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surface,
        shape = FerrashPanelShape,
        title = { Text(text = lStr(R.string.dialog_manual_title), style = MaterialTheme.typography.titleMedium) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = lStr(R.string.dialog_manual_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.secondaryText
                )
                OutlinedTextField(
                    value = ipText,
                    onValueChange = {
                        ipText = it
                        errorMessage = null
                    },
                    label = { Text(lStr(R.string.dialog_manual_ip_label)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = portText,
                    onValueChange = {
                        portText = it
                        errorMessage = null
                    },
                    label = { Text(lStr(R.string.dialog_manual_port_label)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth()
                )
                errorMessage?.let { message ->
                    Text(
                        text = message,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.error
                    )
                }
            }
        },
        confirmButton = {
            Button(
                shape = FerrashButtonShape,
                onClick = {
                    val err = onConfirm(ipText, portText)
                    if (err == null) onDismiss() else errorMessage = err
                }
            ) {
                Text(lStr(R.string.btn_connect), maxLines = 1, softWrap = false)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, shape = FerrashButtonShape) {
                Text(lStr(R.string.btn_cancel))
            }
        }
    )
}
