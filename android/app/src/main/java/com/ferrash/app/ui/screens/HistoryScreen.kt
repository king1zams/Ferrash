package com.ferrash.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.ferrash.app.R
import com.ferrash.app.data.HistoryUiState
import com.ferrash.app.domain.HistoryFilter
import com.ferrash.app.settings.lStr
import com.ferrash.app.settings.labelRes
import com.ferrash.app.ui.components.EmptyStatePanel
import com.ferrash.app.ui.components.FerrashChipRow
import com.ferrash.app.ui.components.FerrashFilterChip
import com.ferrash.app.ui.components.FerrashGroupedRowCard
import com.ferrash.app.ui.components.FerrashIcons
import com.ferrash.app.ui.components.TransferRecordRow
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashListShape
import com.ferrash.app.ui.theme.FerrashPanelShape
import com.ferrash.app.ui.theme.FerrashTheme

/** Halaman Riwayat — catatan pengiriman & penerimaan dengan filter dan pencarian. */
@Composable
fun HistoryScreen(
    uiState: HistoryUiState,
    onFilterChange: (HistoryFilter) -> Unit,
    onQueryChange: (String) -> Unit,
    onClearHistory: () -> Unit
) {
    val colors = FerrashTheme.colors
    var showClearConfirm by remember { mutableStateOf(false) }

    if (showClearConfirm) {
        AlertDialog(
            onDismissRequest = { showClearConfirm = false },
            containerColor = colors.surface,
            shape = FerrashPanelShape,
            title = { Text(lStr(R.string.dialog_clear_history_title)) },
            text = { Text(lStr(R.string.dialog_clear_history_msg)) },
            confirmButton = {
                Button(
                    shape = FerrashButtonShape,
                    onClick = {
                        onClearHistory()
                        showClearConfirm = false
                    }
                ) { Text(lStr(R.string.btn_clear)) }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirm = false }, shape = FerrashButtonShape) {
                    Text(lStr(R.string.btn_cancel))
                }
            }
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    ) {
        item(key = "history-header", contentType = "header") {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = lStr(R.string.history_count, uiState.filteredRecords.size),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.secondaryText
                    )
                    if (uiState.allCount > 0) {
                        IconButton(onClick = { showClearConfirm = true }, modifier = Modifier.size(36.dp)) {
                            Icon(
                                imageVector = FerrashIcons.Delete,
                                contentDescription = lStr(R.string.cd_clear_history),
                                tint = colors.secondaryText,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                }

                OutlinedTextField(
                    value = uiState.query,
                    onValueChange = onQueryChange,
                    placeholder = { Text(lStr(R.string.history_search_hint), maxLines = 1) },
                    leadingIcon = {
                        Icon(FerrashIcons.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                    },
                    singleLine = true,
                    shape = FerrashListShape,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                    modifier = Modifier.fillMaxWidth()
                )

                FerrashChipRow {
                    HistoryFilter.entries.forEach { filter ->
                        FerrashFilterChip(
                            selected = uiState.filter == filter,
                            label = lStr(filter.labelRes()),
                            onClick = { onFilterChange(filter) }
                        )
                    }
                }
            }
        }

        if (uiState.filteredRecords.isEmpty()) {
            item(key = "history-empty", contentType = "empty") {
                Column(modifier = Modifier.padding(top = 14.dp)) {
                    EmptyStatePanel(
                        icon = FerrashIcons.History,
                        title = lStr(
                            if (uiState.allCount == 0) R.string.history_empty_title
                            else R.string.history_no_match_title
                        ),
                        description = lStr(
                            if (uiState.allCount == 0) R.string.history_empty_desc
                            else R.string.history_no_match_desc
                        )
                    )
                }
            }
        } else {
            itemsIndexed(
                items = uiState.filteredRecords,
                key = { _, record -> record.id },
                contentType = { _, _ -> "history-row" }
            ) { index, record ->
                FerrashGroupedRowCard(
                    index = index,
                    lastIndex = uiState.filteredRecords.lastIndex,
                    modifier = Modifier.padding(top = if (index == 0) 14.dp else 0.dp)
                ) {
                    TransferRecordRow(record = record)
                }
            }
        }
    }
}
