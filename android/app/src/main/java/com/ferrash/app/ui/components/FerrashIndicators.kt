package com.ferrash.app.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.ferrash.app.domain.ConnectionStatus
import com.ferrash.app.domain.DeviceType
import com.ferrash.app.domain.TransferStatus
import com.ferrash.app.settings.lStr
import com.ferrash.app.settings.labelRes
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashTheme

/** Indikator titik status + teks ringkas untuk header dan baris perangkat. */
@Composable
fun StatusDotLabel(
    label: String,
    dotColor: Color,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(dotColor)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = FerrashTheme.colors.secondaryText,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/** Badge status pill yang lembut dan tetap mudah dibaca pada Dark maupun Light mode. */
@Composable
fun StatusBadge(
    label: String,
    color: Color,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 9.dp, vertical = 3.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            maxLines = 1,
            softWrap = false
        )
    }
}

/** Ikon jenis perangkat (Windows PC / Android / Other) dalam wadah lembut. */
@Composable
fun DeviceTypeIcon(
    deviceType: DeviceType,
    isHighlighted: Boolean = false,
    modifier: Modifier = Modifier
) {
    val colors = FerrashTheme.colors
    val icon = when (deviceType) {
        DeviceType.WINDOWS -> FerrashIcons.Computer
        DeviceType.ANDROID -> FerrashIcons.Smartphone
        DeviceType.OTHER -> FerrashIcons.Devices
    }
    val containerColor = if (isHighlighted) {
        colors.accentSoft
    } else {
        colors.surfaceSubtle
    }
    val iconTint = if (isHighlighted) colors.accentText else colors.secondaryText

    Box(
        modifier = modifier
            .size(38.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(containerColor),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = lStr(deviceType.labelRes()),
            tint = iconTint,
            modifier = Modifier.size(20.dp)
        )
    }
}

/**
 * Progress bar zero-recomposition / zero-relayout:
 * Nilai animasi dibaca HANYA di dalam `Canvas` (Draw phase), sehingga perubahan progress 60–120 fps
 * tidak memicu recomposition maupun relayout pada `LazyColumn` saat pengguna scrolling.
 */
@Composable
fun FerrashProgressBar(
    progress: Float,
    color: Color,
    modifier: Modifier = Modifier
) {
    val animatedState = animateFloatAsState(
        targetValue = progress.coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 180, easing = FastOutSlowInEasing),
        label = "transferProgress"
    )
    val trackColor = FerrashTheme.colors.border.copy(alpha = 0.55f)

    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(6.dp)
    ) {
        val radius = CornerRadius(size.height / 2f, size.height / 2f)
        drawRoundRect(color = trackColor, cornerRadius = radius)
        val fillWidth = size.width * animatedState.value
        if (fillWidth > 0f) {
            drawRoundRect(
                color = color,
                size = Size(width = fillWidth, height = size.height),
                cornerRadius = radius
            )
        }
    }
}

/** Tampilan kosong yang bersih dengan ikon vektor dan tombol aksi opsional. */
@Composable
fun EmptyStatePanel(
    icon: ImageVector,
    title: String,
    description: String,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onActionClick: (() -> Unit)? = null
) {
    val colors = FerrashTheme.colors
    FerrashGroupedList(modifier = modifier) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(colors.surfaceSubtle),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = colors.secondaryText,
                    modifier = Modifier.size(22.dp)
                )
            }
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = colors.primaryText,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = colors.secondaryText,
                textAlign = TextAlign.Center
            )
            if (actionLabel != null && onActionClick != null) {
                Spacer(modifier = Modifier.height(14.dp))
                OutlinedButton(onClick = onActionClick, shape = FerrashButtonShape) {
                    Text(text = actionLabel, maxLines = 1, softWrap = false)
                }
            }
        }
    }
}

/** Helper memetakan ConnectionStatus ke warna semantik Ferrash. */
@Composable
fun connectionStatusColor(status: ConnectionStatus): Color {
    val colors = FerrashTheme.colors
    return when (status) {
        ConnectionStatus.CONNECTED -> colors.success
        ConnectionStatus.CONNECTING -> colors.warning
        ConnectionStatus.DISCOVERED -> colors.accentText
        ConnectionStatus.DISCONNECTED -> colors.secondaryText
    }
}

/** Helper memetakan TransferStatus ke warna semantik Ferrash. */
@Composable
fun transferStatusColor(status: TransferStatus): Color {
    val colors = FerrashTheme.colors
    return when (status) {
        TransferStatus.COMPLETED -> colors.success
        TransferStatus.TRANSFERRING, TransferStatus.CONNECTING, TransferStatus.RESUMING -> colors.accentText
        TransferStatus.WAITING, TransferStatus.VERIFYING, TransferStatus.PAUSED, TransferStatus.INTERRUPTED -> colors.warning
        TransferStatus.FAILED -> colors.error
        TransferStatus.CANCELLED -> colors.secondaryText
    }
}
