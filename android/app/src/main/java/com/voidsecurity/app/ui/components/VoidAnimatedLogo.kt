package com.voidsecurity.app.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.voidsecurity.app.ui.theme.VoidColors

/**
 * Animated Void v3 `[◉]` singularity emblem matching `src/assets/dark.svg`.
 * Used on splash, App Lock, and the Void NFC Gatekeeper Sheet.
 */
@Composable
fun VoidAnimatedLogo(
    modifier: Modifier = Modifier,
    size: Dp = 64.dp,
    pulseActive: Boolean = false,
    accentOverride: Color? = null,
) {
    val transition = rememberInfiniteTransition(label = "void-singularity")
    val rotation by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 9000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "ring-rotation",
    )
    val pulse by transition.animateFloat(
        initialValue = 0.88f,
        targetValue = 1.14f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (pulseActive) 950 else 2200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "halo-pulse",
    )

    val ringColors = if (accentOverride != null) {
        listOf(accentOverride, VoidColors.VioletSoft, VoidColors.CyanHorizon, accentOverride)
    } else {
        listOf(
            VoidColors.VioletCore,
            VoidColors.VioletSoft,
            VoidColors.CyanHorizon,
            VoidColors.TealCaustic,
        )
    }

    Canvas(modifier = modifier.size(size)) {
        val radius = this.size.minDimension / 2f
        val center = Offset(this.size.width / 2f, this.size.height / 2f)

        // Outer ambient halo
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(
                    (accentOverride ?: VoidColors.VioletCore).copy(alpha = if (pulseActive) 0.36f else 0.20f),
                    Color.Transparent,
                ),
                center = center,
                radius = radius * 1.15f * pulse,
            ),
            radius = radius * 1.15f * pulse,
            center = center,
        )

        // NFC expanding wave when actively waiting for a YubiKey tap
        if (pulseActive) {
            drawCircle(
                color = VoidColors.CyanHorizon.copy(alpha = (1.15f - pulse).coerceIn(0.05f, 0.45f)),
                radius = radius * (0.72f * pulse),
                center = center,
                style = Stroke(width = radius * 0.035f),
            )
        }

        // Abyss core
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(Color(0xFF020105), Color(0xFF020105), Color(0xFF0D0920), Color(0xFF221647)),
                center = center,
                radius = radius * 0.68f,
            ),
            radius = radius * 0.68f,
            center = center,
        )

        // Silver singularity inner gleam
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(
                    Color(0xF5F8FAFC),
                    Color(0xB8CBD5E1),
                    Color(0x4564748B),
                    Color.Transparent,
                ),
                center = center,
                radius = radius * 0.46f,
            ),
            radius = radius * 0.46f,
            center = center,
        )

        // Rotating gradient event-horizon ring
        rotate(degrees = rotation, pivot = center) {
            drawCircle(
                brush = Brush.linearGradient(colors = ringColors),
                radius = radius * 0.70f,
                center = center,
                style = Stroke(width = radius * 0.11f),
            )
        }

        // Caustic inner rim
        drawCircle(
            color = VoidColors.CyanIce.copy(alpha = 0.50f),
            radius = radius * 0.675f,
            center = center,
            style = Stroke(width = radius * 0.022f),
        )
    }
}
