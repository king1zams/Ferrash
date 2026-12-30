package com.ferrash.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import com.ferrash.app.R
import com.ferrash.app.data.ActivityUiState
import com.ferrash.app.settings.lStr
import com.ferrash.app.ui.components.ActiveTransferRow
import com.ferrash.app.ui.components.EmptyStatePanel
import com.ferrash.app.ui.components.FerrashGroupedRowCard
import com.ferrash.app.ui.components.FerrashIcons
import com.ferrash.app.ui.components.FerrashSectionHeader

/** Halaman Aktivitas — memantau seluruh pengiriman & penerimaan aktif secara real-time. */
@Composable
fun ActivityScreen(
    uiState: ActivityUiState,
    onCancelTransfer: (String) -> Unit,
    onPauseTransfer: (String) -> Unit = {},
    onResumeTransfer: (String) -> Unit = {},
    onRetryTransferFromBeginning: (String) -> Unit = {},
    onOpenSend: () -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    ) {
        item(key = "activity-header", contentType = "section-header") {
            FerrashSectionHeader(
                title = lStr(R.string.activity_title),
                subtitle = if (uiState.activeTransfers.isEmpty()) {
                    lStr(R.string.activity_empty_sub)
                } else {
                    lStr(R.string.activity_running_sub, uiState.activeTransfers.size)
                },
                modifier = Modifier.padding(bottom = 12.dp)
            )
        }

        if (uiState.activeTransfers.isEmpty()) {
            item(key = "activity-empty", contentType = "empty") {
                EmptyStatePanel(
                    icon = FerrashIcons.Activity,
                    title = lStr(R.string.activity_empty_title),
                    description = lStr(R.string.activity_empty_desc),
                    actionLabel = lStr(R.string.btn_send_files),
                    onActionClick = onOpenSend
                )
            }
        } else {
            itemsIndexed(
                items = uiState.activeTransfers,
                key = { _, transfer -> transfer.transferId },
                contentType = { _, _ -> "active-row" }
            ) { index, transfer ->
                FerrashGroupedRowCard(
                    index = index,
                    lastIndex = uiState.activeTransfers.lastIndex
                ) {
                    ActiveTransferRow(
                        transfer = transfer,
                        onCancelClick = { onCancelTransfer(transfer.transferId) },
                        onPauseClick = { onPauseTransfer(transfer.transferId) },
                        onResumeClick = { onResumeTransfer(transfer.transferId) },
                        onRetryFromBeginningClick = { onRetryTransferFromBeginning(transfer.transferId) }
                    )
                }
            }
        }
    }
}
