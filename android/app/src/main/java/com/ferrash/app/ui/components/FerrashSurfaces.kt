package com.ferrash.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.ferrash.app.ui.theme.FerrashListShape
import com.ferrash.app.ui.theme.FerrashPanelShape
import com.ferrash.app.ui.theme.FerrashTheme

/**
 * Calm Quiet Precision background surface matching Windows flat canvas (#17191F / #F3F4F7).
 */
@Composable
fun FerrashAmbientBackground(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(FerrashTheme.colors.background)
    ) {
        content()
    }
}

/**
 * Quiet Precision elevated container: clean solid surface with crisp 1dp border.
 */
@Composable
fun FerrashGlassPanel(
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = PaddingValues(16.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = FerrashTheme.colors

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(FerrashPanelShape)
            .background(colors.surface)
            .border(1.dp, colors.border, FerrashPanelShape)
            .padding(contentPadding),
        content = content
    )
}

/** Kontainer daftar solid untuk blok statis kecil (misalnya EmptyState / Settings group). */
@Composable
fun FerrashGroupedList(
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = FerrashTheme.colors
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = FerrashListShape,
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(modifier = Modifier.fillMaxWidth(), content = content)
    }
}

/**
 * Bentuk baris untuk item `LazyColumn` yang tampil menyatu seperti satu grup solid
 * tanpa mengorbankan lazy recycling.
 */
fun groupedRowShape(index: Int, lastIndex: Int): Shape {
    val radius = 10.dp
    return when {
        lastIndex <= 0 -> RoundedCornerShape(radius)
        index == 0 -> RoundedCornerShape(topStart = radius, topEnd = radius)
        index == lastIndex -> RoundedCornerShape(bottomStart = radius, bottomEnd = radius)
        else -> RoundedCornerShape(0.dp)
    }
}

/**
 * LazyColumn grouped row wrapper with crisp 1dp border matching FerrashGroupedList
 * so single-item and multi-item lists share identical Quiet Precision geometry.
 */
@Composable
fun FerrashGroupedRowCard(
    index: Int,
    lastIndex: Int,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    val colors = FerrashTheme.colors
    val shape = groupedRowShape(index, lastIndex)
    val baseModifier = if (lastIndex <= 0) {
        modifier
            .fillMaxWidth()
            .clip(shape)
            .background(colors.surface)
            .border(1.dp, colors.border, shape)
    } else {
        modifier
            .fillMaxWidth()
            .clip(shape)
            .background(colors.surface)
            .drawWithContent {
                drawContent()
                val stroke = 1.dp.toPx()
                val half = stroke / 2f
                val borderColor = colors.border
                drawLine(borderColor, Offset(half, 0f), Offset(half, size.height), stroke)
                drawLine(borderColor, Offset(size.width - half, 0f), Offset(size.width - half, size.height), stroke)
                if (index == 0) {
                    drawLine(borderColor, Offset(0f, half), Offset(size.width, half), stroke)
                }
                if (index == lastIndex) {
                    drawLine(borderColor, Offset(0f, size.height - half), Offset(size.width, size.height - half), stroke)
                }
            }
    }

    Column(modifier = baseModifier) {
        content()
        if (index < lastIndex) FerrashDivider()
    }
}

/** High-contrast Quiet Precision toggle switch for Dark and Light mode. */
@Composable
fun FerrashSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = FerrashTheme.colors
    Switch(
        checked = checked,
        onCheckedChange = onCheckedChange,
        modifier = modifier,
        colors = SwitchDefaults.colors(
            checkedThumbColor = if (colors.isDark) Color(0xFF0F141E) else Color.White,
            checkedTrackColor = colors.accent,
            checkedBorderColor = colors.accent,
            uncheckedThumbColor = colors.secondaryText,
            uncheckedTrackColor = colors.surfaceSubtle,
            uncheckedBorderColor = if (colors.isDark) Color(0xFF4B5567) else Color(0xFFC0C7D4)
        )
    )
}

/** Garis pemisah tipis antar baris dalam satu grup. */
@Composable
fun FerrashDivider(modifier: Modifier = Modifier) {
    HorizontalDivider(modifier = modifier, color = FerrashTheme.colors.hairline)
}

/** Header bagian halaman yang responsif (judul tidak pernah terbungkus per huruf). */
@Composable
fun FerrashSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    trailing: @Composable RowScope.() -> Unit = {}
) {
    val colors = FerrashTheme.colors
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = colors.primaryText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.secondaryText,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Row(
            modifier = Modifier.padding(start = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(2.dp),
            content = trailing
        )
    }
}

/** Baris chip horizontal yang ringan agar label chip tidak terbungkus di layar kecil. */
@Composable
fun FerrashChipRow(
    modifier: Modifier = Modifier,
    content: @Composable RowScope.() -> Unit
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        content = content
    )
}

/** FilterChip bergaya Ferrash: sudut 10dp, label satu baris, aksen biru lembut saat dipilih. */
@Composable
fun FerrashFilterChip(
    selected: Boolean,
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = FerrashTheme.colors
    FilterChip(
        selected = selected,
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(8.dp),
        label = {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
                softWrap = false
            )
        },
        colors = FilterChipDefaults.filterChipColors(
            labelColor = colors.secondaryText,
            selectedContainerColor = colors.accentSoft,
            selectedLabelColor = colors.accentText
        ),
        border = FilterChipDefaults.filterChipBorder(
            enabled = true,
            selected = selected,
            borderColor = colors.border,
            selectedBorderColor = colors.accent.copy(alpha = 0.55f)
        )
    )
}

/** Ferrash brand mark with Quiet Precision proportions matching Windows. */
@Composable
fun FerrashLogoMark(
    size: Dp = 28.dp,
    modifier: Modifier = Modifier
) {
    val colors = FerrashTheme.colors
    val markColor = colors.accent
    val fgColor = if (colors.isDark) Color(0xFF0F141E) else Color.White

    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val corner = CornerRadius(w * 0.25f, h * 0.25f)

        drawRoundRect(
            color = markColor,
            cornerRadius = corner
        )

        val unit = w / 32f
        val barCorner = CornerRadius(unit * 1.2f, unit * 1.2f)

        drawRoundRect(fgColor, Offset(9f * unit, 7f * unit), Size(4.2f * unit, 18f * unit), barCorner)
        drawRoundRect(fgColor, Offset(9f * unit, 7f * unit), Size(14.5f * unit, 4.2f * unit), barCorner)
        drawRoundRect(fgColor, Offset(9f * unit, 14f * unit), Size(11.2f * unit, 3.8f * unit), barCorner)
        drawRoundRect(fgColor, Offset(19.5f * unit, 20.8f * unit), Size(4.2f * unit, 4.2f * unit), barCorner)
    }
}
