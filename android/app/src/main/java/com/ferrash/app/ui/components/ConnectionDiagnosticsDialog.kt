package com.ferrash.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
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
import com.ferrash.app.network.ConnectionDiagnostic
import com.ferrash.app.network.DiagnosticStage
import com.ferrash.app.settings.AppLanguage
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashDialogShape
import com.ferrash.app.ui.theme.FerrashMonoStyle
import com.ferrash.app.ui.theme.FerrashTheme

/**
 * Quiet Precision Connection Diagnostics dialog for Android matching Windows `diagnostics_ui.rs`:
 * - 6-stage visual pipeline (`Discovery -> Address -> TCP -> TLS -> Handshake -> Ready`)
 * - Actionable failure summary & suggested recovery step
 * - Read-only `Run Diagnostics` checks breakdown
 * - Expandable Technical Details (non-sensitive)
 * - Conditional Retry button (only shown when `diagnostic.isRetryable` is true)
 */
@Composable
fun ConnectionDiagnosticsDialog(
    lang: AppLanguage,
    diagnostic: ConnectionDiagnostic?,
    running: Boolean,
    targetLabel: String,
    onRunDiagnostics: () -> Unit,
    onRetry: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = FerrashTheme.colors
    val idLang = lang == AppLanguage.INDONESIAN
    var showTechnical by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.elevated,
        shape = FerrashDialogShape,
        title = {
            Column {
                Text(
                    text = if (idLang) "Diagnostik Koneksi" else "Connection Diagnostics",
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.primaryText
                )
                Text(
                    text = targetLabel,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.secondaryText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                DiagnosticStagePipeline(
                    idLang = idLang,
                    diagnostic = diagnostic,
                    running = running
                )

                if (running) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(colors.surface)
                            .border(1.dp, colors.border, RoundedCornerShape(10.dp))
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = colors.accent
                        )
                        Text(
                            text = if (idLang) "Menjalankan pemeriksaan jaringan..." else "Running read-only diagnostics...",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.primaryText
                        )
                    }
                } else if (diagnostic != null) {
                    val statusColor = if (diagnostic.isSuccess) colors.success else colors.error
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(statusColor.copy(alpha = if (colors.isDark) 0.12f else 0.08f))
                            .border(1.dp, statusColor.copy(alpha = 0.40f), RoundedCornerShape(10.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = diagnostic.title,
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.primaryText
                        )
                        Text(
                            text = diagnostic.description,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.primaryText
                        )
                        Text(
                            text = "${if (idLang) "Saran" else "Suggested action"}: ${diagnostic.suggestedAction}",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.secondaryText
                        )
                    }

                    if (diagnostic.checks.isNotEmpty()) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(colors.surface)
                                .border(1.dp, colors.border, RoundedCornerShape(10.dp))
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            diagnostic.checks.forEach { check ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(8.dp)
                                            .clip(CircleShape)
                                            .background(if (check.passed) colors.success else colors.error)
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = check.label,
                                            style = MaterialTheme.typography.labelMedium,
                                            color = colors.primaryText,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = check.detail,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = colors.secondaryText,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }
                        }
                    }

                    TextButton(
                        onClick = { showTechnical = !showTechnical },
                        shape = FerrashButtonShape
                    ) {
                        Text(
                            text = if (showTechnical) {
                                if (idLang) "Sembunyikan detail teknis ▲" else "Hide technical details ▲"
                            } else {
                                if (idLang) "Tampilkan detail teknis ▼" else "Show technical details ▼"
                            },
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.accentText
                        )
                    }

                    if (showTechnical) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(colors.surfaceSubtle)
                                .border(1.dp, colors.border, RoundedCornerShape(8.dp))
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            TechLine("Connection ID", diagnostic.connectionId)
                            TechLine("Stage", diagnostic.stage.code)
                            TechLine("Error Code", diagnostic.errorCode.code)
                            TechLine("Destination IP", diagnostic.technical.destinationIp ?: "-")
                            TechLine("Address Family", diagnostic.technical.addressFamily ?: "-")
                            TechLine("Port", diagnostic.technical.destinationPort?.toString() ?: "-")
                            diagnostic.technical.localIp?.let { localIp ->
                                val iface = diagnostic.technical.localInterface
                                TechLine("Local Interface", if (iface != null) "$localIp ($iface)" else localIp)
                            }
                            if (diagnostic.technical.attemptedCandidates.isNotEmpty()) {
                                TechLine("Attempted", diagnostic.technical.attemptedCandidates.joinToString(", "))
                            }
                            TechLine("Elapsed", "${diagnostic.technical.elapsedMs} ms")
                            TechLine("Timestamp", diagnostic.timestampMs.toString())
                            if (diagnostic.technicalDetails.isNotBlank()) {
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = diagnostic.technicalDetails,
                                    style = FerrashMonoStyle,
                                    color = colors.secondaryText
                                )
                            }
                        }
                    }
                } else {
                    Text(
                        text = if (idLang) {
                            "Tekan 'Jalankan Diagnostik' untuk memeriksa jaringan Wi-Fi lokal, alamat tujuan, port TCP, TLS 1.3, dan handshake Ferrash secara aman."
                        } else {
                            "Tap 'Run Diagnostics' to safely inspect your local Wi-Fi interface, destination address, TCP port reachability, TLS 1.3, and Ferrash handshake."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.secondaryText
                    )
                }
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (diagnostic?.isRetryable == true && !running) {
                    OutlinedButton(onClick = onRetry, shape = FerrashButtonShape) {
                        Text(if (idLang) "Coba lagi" else "Retry", maxLines = 1)
                    }
                }
                Button(
                    onClick = onRunDiagnostics,
                    enabled = !running,
                    shape = FerrashButtonShape
                ) {
                    Text(if (idLang) "Jalankan" else "Run Diagnostics", maxLines = 1)
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, shape = FerrashButtonShape) {
                Text(if (idLang) "Tutup" else "Close")
            }
        }
    )
}

@Composable
private fun DiagnosticStagePipeline(
    idLang: Boolean,
    diagnostic: ConnectionDiagnostic?,
    running: Boolean
) {
    val colors = FerrashTheme.colors
    val steps = listOf(
        DiagnosticStage.DISCOVERY to (if (idLang) "Penemuan" else "Discovery"),
        DiagnosticStage.ADDRESS_RESOLUTION to (if (idLang) "Alamat" else "Address"),
        DiagnosticStage.TCP_CONNECTION to "TCP",
        DiagnosticStage.TLS_HANDSHAKE to "TLS",
        DiagnosticStage.APPLICATION_HANDSHAKE to "Handshake",
        DiagnosticStage.READY to (if (idLang) "Siap" else "Ready")
    )

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        steps.forEachIndexed { idx, (_, label) ->
            val dotColor = when {
                running -> colors.accentText
                diagnostic == null -> colors.mutedText
                diagnostic.isSuccess -> colors.success
                idx < diagnostic.stage.stepIndex -> colors.success
                idx == diagnostic.stage.stepIndex -> colors.error
                else -> colors.mutedText
            }
            val bgColor = when {
                diagnostic?.isSuccess == true -> colors.success.copy(alpha = 0.12f)
                diagnostic != null && idx == diagnostic.stage.stepIndex -> colors.error.copy(alpha = 0.14f)
                diagnostic != null && idx < diagnostic.stage.stepIndex -> colors.success.copy(alpha = 0.10f)
                else -> colors.surface
            }

            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(bgColor)
                    .border(1.dp, dotColor.copy(alpha = 0.4f), RoundedCornerShape(6.dp))
                    .padding(horizontal = 7.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(dotColor)
                )
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelSmall,
                    color = if (dotColor == colors.mutedText) colors.mutedText else colors.primaryText,
                    maxLines = 1,
                    softWrap = false
                )
            }
            if (idx < steps.lastIndex) {
                Text(
                    text = "→",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.mutedText
                )
            }
        }
    }
}

@Composable
private fun TechLine(key: String, value: String) {
    val colors = FerrashTheme.colors
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = "$key:",
            style = MaterialTheme.typography.labelSmall,
            color = colors.mutedText
        )
        Text(
            text = value,
            style = FerrashMonoStyle,
            color = colors.primaryText,
            modifier = Modifier.weight(1f)
        )
    }
}
