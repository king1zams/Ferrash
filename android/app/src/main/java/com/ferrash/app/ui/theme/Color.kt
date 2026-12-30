package com.ferrash.app.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

// Ferrash — Quiet Precision Color Tokens (synchronized with Windows src/ui/theme.rs)

// Dark Palette
val DarkBackground = Color(0xFF17191F)
val DarkSecondaryBackground = Color(0xFF1D2129)
val DarkSurface = Color(0xFF252A34)
val DarkElevated = Color(0xFF2B313D)
val DarkHover = Color(0xFF2B313D)
val DarkBorder = Color(0xFF343B48)
val DarkHairline = Color(0xFF2C323E)
val DarkPrimaryText = Color(0xFFE8EAF0)
val DarkSecondaryText = Color(0xFF929BAA)
val DarkMutedText = Color(0xFF697385)

val DarkAccent = Color(0xFF7398E8)
val DarkAccentHover = Color(0xFF8CAAF0)
val DarkAccentPressed = Color(0xFF5F82D0)
val DarkAccentSoft = Color(0xFF252F43)

val DarkSuccess = Color(0xFF65B99A)
val DarkWarning = Color(0xFFDDB36F)
val DarkError = Color(0xFFDF7777)

// Light Palette (Soft Neutral Surfaces, Never Harsh Pure White Canvas)
val LightBackground = Color(0xFFF3F4F7)
val LightSecondaryBackground = Color(0xFFECEEF2)
val LightSurface = Color(0xFFFBFBFC)
val LightElevated = Color(0xFFFFFFFF)
val LightHover = Color(0xFFE8ECF3)
val LightBorder = Color(0xFFDCE0E8)
val LightHairline = Color(0xFFE4E7EE)
val LightPrimaryText = Color(0xFF1A1D24)
val LightSecondaryText = Color(0xFF5C6577)
val LightMutedText = Color(0xFF8A93A5)

val LightAccent = Color(0xFF4D73C7)
val LightAccentHover = Color(0xFF3E63B5)
val LightAccentPressed = Color(0xFF3254A0)
val LightAccentSoft = Color(0xFFE6EEF9)

val LightSuccess = Color(0xFF2C8E6D)
val LightWarning = Color(0xFFB5842A)
val LightError = Color(0xFFC94B4B)

/** Spacing scale based on 4dp grid. */
object FerrashSpace {
    val xs = 4.dp
    val sm = 8.dp
    val md = 12.dp
    val lg = 16.dp
    val x20 = 20.dp
    val xl = 24.dp
    val x2xl = 32.dp
    val x3xl = 40.dp
}

/** Token warna Quiet Precision yang dijamin @Immutable oleh Compose Compiler. */
@Immutable
data class FerrashColors(
    val background: Color,
    val secondaryBackground: Color,
    val surface: Color,
    val elevated: Color,
    val surfaceSubtle: Color,
    val glassSurface: Color,
    val navBarSurface: Color,
    val hover: Color,
    val border: Color,
    val hairline: Color,
    val highlightRim: Color,
    val primaryText: Color,
    val secondaryText: Color,
    val mutedText: Color,
    val accent: Color,
    val accentPressed: Color,
    val accentText: Color,
    val accentSoft: Color,
    val ambientPrimary: Color,
    val ambientSecondary: Color,
    val success: Color,
    val warning: Color,
    val error: Color,
    val isDark: Boolean
)

val DarkFerrashColors = FerrashColors(
    background = DarkBackground,
    secondaryBackground = DarkSecondaryBackground,
    surface = DarkSurface,
    elevated = DarkElevated,
    surfaceSubtle = DarkSecondaryBackground,
    glassSurface = DarkSurface,
    navBarSurface = DarkSecondaryBackground,
    hover = DarkHover,
    border = DarkBorder,
    hairline = DarkHairline,
    highlightRim = Color(0x0CFFFFFF),
    primaryText = DarkPrimaryText,
    secondaryText = DarkSecondaryText,
    mutedText = DarkMutedText,
    accent = DarkAccent,
    accentPressed = DarkAccentPressed,
    accentText = DarkAccentHover,
    accentSoft = DarkAccentSoft,
    ambientPrimary = DarkAccent,
    ambientSecondary = DarkAccent,
    success = DarkSuccess,
    warning = DarkWarning,
    error = DarkError,
    isDark = true
)

val LightFerrashColors = FerrashColors(
    background = LightBackground,
    secondaryBackground = LightSecondaryBackground,
    surface = LightSurface,
    elevated = LightElevated,
    surfaceSubtle = LightSecondaryBackground,
    glassSurface = LightSurface,
    navBarSurface = LightSecondaryBackground,
    hover = LightHover,
    border = LightBorder,
    hairline = LightHairline,
    highlightRim = Color(0xB3FFFFFF),
    primaryText = LightPrimaryText,
    secondaryText = LightSecondaryText,
    mutedText = LightMutedText,
    accent = LightAccent,
    accentPressed = LightAccentPressed,
    accentText = LightAccentHover,
    accentSoft = LightAccentSoft,
    ambientPrimary = LightAccent,
    ambientSecondary = LightAccent,
    success = LightSuccess,
    warning = LightWarning,
    error = LightError,
    isDark = false
)

val LocalFerrashColors = staticCompositionLocalOf { DarkFerrashColors }
