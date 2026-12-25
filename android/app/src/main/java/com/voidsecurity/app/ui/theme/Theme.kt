package com.voidsecurity.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlin.math.abs

enum class VoidThemeMode { SYSTEM, DARK, LIGHT, AMOLED }

@Immutable
data class VoidSurfaceTokens(
    val glassBg: Color,
    val borderHair: Color,
    val borderStrong: Color,
    val textSoft: Color,
    val textFaint: Color,
    val isDark: Boolean,
)

val LocalVoidTokens = staticCompositionLocalOf {
    VoidSurfaceTokens(
        glassBg = VoidColors.ObsidianGlass,
        borderHair = VoidColors.ObsidianGlassBorder,
        borderStrong = VoidColors.ObsidianBorderStrong,
        textSoft = VoidColors.ObsidianTextSoft,
        textFaint = VoidColors.ObsidianTextFaint,
        isDark = true,
    )
}

private fun hslToColor(h: Float, s: Float, l: Float): Color {
    val hue = ((h % 360f) + 360f) % 360f
    val c = (1f - abs(2f * l - 1f)) * s
    val x = c * (1f - abs((hue / 60f) % 2f - 1f))
    val m = l - c / 2f
    val (r, g, b) = when {
        hue < 60f -> Triple(c, x, 0f)
        hue < 120f -> Triple(x, c, 0f)
        hue < 180f -> Triple(0f, c, x)
        hue < 240f -> Triple(0f, x, c)
        hue < 300f -> Triple(x, 0f, c)
        else -> Triple(c, 0f, x)
    }
    return Color(r + m, g + m, b + m, 1f)
}

fun buildVoidDarkScheme(amoled: Boolean, accentHue: Float? = null): ColorScheme {
    val primary = accentHue?.let { hslToColor(it, 0.90f, 0.80f) } ?: VoidColors.VioletSoft
    val primaryContainer = accentHue?.let { hslToColor(it, 0.45f, 0.28f) } ?: VoidColors.VioletContainer
    return darkColorScheme(
        primary = primary,
        onPrimary = Color(0xFF0B0A10),
        primaryContainer = primaryContainer,
        onPrimaryContainer = VoidColors.VioletLightContainer,
        secondary = VoidColors.CyanHorizon,
        onSecondary = Color(0xFF08070D),
        tertiary = VoidColors.TealCaustic,
        background = if (amoled) VoidColors.AmoledBg else VoidColors.ObsidianBg,
        onBackground = VoidColors.ObsidianTextPrimary,
        surface = if (amoled) VoidColors.AmoledSurface else VoidColors.ObsidianSurface,
        onSurface = VoidColors.ObsidianTextPrimary,
        surfaceVariant = if (amoled) VoidColors.AmoledCard else VoidColors.ObsidianSurfaceVariant,
        onSurfaceVariant = VoidColors.ObsidianTextSoft,
        outline = VoidColors.ObsidianGlassBorder,
        outlineVariant = VoidColors.ObsidianBorderStrong,
        error = VoidColors.AlertRose,
        onError = Color(0xFF1A060B),
    )
}

fun buildVoidLightScheme(accentHue: Float? = null): ColorScheme {
    val primary = accentHue?.let { hslToColor(it, 0.72f, 0.42f) } ?: VoidColors.VioletDeep
    val primaryContainer = accentHue?.let { hslToColor(it, 0.75f, 0.92f) } ?: VoidColors.VioletLightContainer
    return lightColorScheme(
        primary = primary,
        onPrimary = Color.White,
        primaryContainer = primaryContainer,
        onPrimaryContainer = Color(0xFF21005D),
        secondary = Color(0xFF0284C7),
        tertiary = Color(0xFF0D9488),
        background = VoidColors.LightBg,
        onBackground = VoidColors.LightTextPrimary,
        surface = VoidColors.LightSurface,
        onSurface = VoidColors.LightTextPrimary,
        surfaceVariant = VoidColors.LightSurfaceVariant,
        onSurfaceVariant = VoidColors.LightTextSoft,
        outline = VoidColors.LightBorder,
        error = VoidColors.AlertRoseLight,
    )
}

val VoidShapes = Shapes(
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

@Composable
fun VoidTheme(
    themeMode: VoidThemeMode = VoidThemeMode.DARK,
    useMaterialYou: Boolean = false,
    customAccentHue: Float? = null,
    content: @Composable () -> Unit,
) {
    val systemDark = isSystemInDarkTheme()
    val isDark = when (themeMode) {
        VoidThemeMode.DARK, VoidThemeMode.AMOLED -> true
        VoidThemeMode.LIGHT -> false
        VoidThemeMode.SYSTEM -> systemDark
    }
    val amoled = themeMode == VoidThemeMode.AMOLED
    val context = LocalContext.current

    val colorScheme = when {
        useMaterialYou && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val dynamic = if (isDark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
            if (amoled) dynamic.copy(background = Color.Black, surface = Color(0xFF08070D)) else dynamic
        }
        isDark -> buildVoidDarkScheme(amoled = amoled, accentHue = customAccentHue)
        else -> buildVoidLightScheme(accentHue = customAccentHue)
    }

    val tokens = if (isDark) {
        VoidSurfaceTokens(
            glassBg = if (amoled) Color(0xB80C0A12) else VoidColors.ObsidianGlass,
            borderHair = VoidColors.ObsidianGlassBorder,
            borderStrong = VoidColors.ObsidianBorderStrong,
            textSoft = VoidColors.ObsidianTextSoft,
            textFaint = VoidColors.ObsidianTextFaint,
            isDark = true,
        )
    } else {
        VoidSurfaceTokens(
            glassBg = VoidColors.LightGlass,
            borderHair = VoidColors.LightBorder,
            borderStrong = Color(0x3D4A3B75),
            textSoft = VoidColors.LightTextSoft,
            textFaint = VoidColors.LightTextFaint,
            isDark = false,
        )
    }

    CompositionLocalProvider(LocalVoidTokens provides tokens) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = VoidTypography,
            shapes = VoidShapes,
            content = content,
        )
    }
}
