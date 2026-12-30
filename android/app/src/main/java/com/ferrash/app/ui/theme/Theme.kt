package com.ferrash.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.graphics.Color
import com.ferrash.app.settings.ThemeMode

private val FerrashDarkColorScheme = darkColorScheme(
    primary = DarkAccent,
    onPrimary = Color(0xFF0F141E),
    primaryContainer = DarkAccentSoft,
    onPrimaryContainer = DarkAccentHover,
    secondary = DarkAccentHover,
    onSecondary = DarkBackground,
    background = DarkBackground,
    onBackground = DarkPrimaryText,
    surface = DarkSurface,
    onSurface = DarkPrimaryText,
    surfaceVariant = DarkSecondaryBackground,
    onSurfaceVariant = DarkSecondaryText,
    surfaceContainerHighest = DarkElevated,
    outline = DarkBorder,
    outlineVariant = DarkHairline,
    error = DarkError,
    onError = Color(0xFF1D1010)
)

private val FerrashLightColorScheme = lightColorScheme(
    primary = LightAccent,
    onPrimary = Color.White,
    primaryContainer = LightAccentSoft,
    onPrimaryContainer = LightAccentHover,
    secondary = LightAccentHover,
    onSecondary = Color.White,
    background = LightBackground,
    onBackground = LightPrimaryText,
    surface = LightSurface,
    onSurface = LightPrimaryText,
    surfaceVariant = LightSecondaryBackground,
    onSurfaceVariant = LightSecondaryText,
    surfaceContainerHighest = LightSecondaryBackground,
    outline = LightBorder,
    outlineVariant = LightHairline,
    error = LightError,
    onError = Color.White
)

object FerrashTheme {
    val colors: FerrashColors
        @Composable
        @ReadOnlyComposable
        get() = LocalFerrashColors.current
}

@Composable
fun FerrashTheme(
    themeMode: ThemeMode = ThemeMode.DARK,
    content: @Composable () -> Unit
) {
    val useDark = when (themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }

    val colorScheme = if (useDark) FerrashDarkColorScheme else FerrashLightColorScheme
    val extendedColors = if (useDark) DarkFerrashColors else LightFerrashColors

    CompositionLocalProvider(LocalFerrashColors provides extendedColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = FerrashTypography,
            shapes = FerrashShapes,
            content = content
        )
    }
}
