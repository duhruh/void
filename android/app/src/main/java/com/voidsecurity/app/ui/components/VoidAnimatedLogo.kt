package com.voidsecurity.app.ui.components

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
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.voidsecurity.app.ui.theme.VoidColors
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Semantic black-hole motion variants matching the desktop Void Singularity Motion Library
 * (`src/renderer/components/motion/VoidSingularity.tsx` & `motion.css`, RFC 0002 Section 5.4).
 * Zero whole-logo mechanical spin; zero green on the black-hole mark.
 */
enum class VoidSingularityVariant {
    /** Idle ambient wave with smoothly drifting spectral gradient and whisper-subtle mist breath. */
    AURORA_TIDE,

    /** Dedicated YubiKey touch / Gatekeeper consent pulse: lavender-violet & silver exhale, zero green. */
    SINGULARITY_PULSE,

    /** Active cryptographic work (decrypting): three concentric spectral rings collapsing inward. */
    GRAVITATIONAL_PULL,
}

/**
 * Animated Void v3 `[◉]` singularity emblem matching the desktop Void Singularity Motion Library.
 * Used on splash, App Lock, Onboarding, and the Void NFC Gatekeeper Sheet.
 */
@Composable
fun VoidAnimatedLogo(
    modifier: Modifier = Modifier,
    size: Dp = 64.dp,
    pulseActive: Boolean = false,
    accentOverride: Color? = null,
    variant: VoidSingularityVariant = if (pulseActive) {
        VoidSingularityVariant.SINGULARITY_PULSE
    } else {
        VoidSingularityVariant.AURORA_TIDE
    },
) {
    val transition = rememberInfiniteTransition(label = "void-singularity")
    val durationMs = when (variant) {
        VoidSingularityVariant.AURORA_TIDE -> 3600
        VoidSingularityVariant.SINGULARITY_PULSE -> 2200
        VoidSingularityVariant.GRAVITATIONAL_PULL -> 2100
    }
    val phase by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = durationMs, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "void-phase",
    )

    val spectralColors = if (accentOverride != null) {
        listOf(accentOverride, VoidColors.VioletSoft, accentOverride)
    } else {
        listOf(
            VoidColors.VioletCore,
            VoidColors.VioletSoft,
            VoidColors.CyanHorizon,
            VoidColors.TealCaustic,
        )
    }

    val pulseRingColors = if (accentOverride != null) {
        listOf(accentOverride, VoidColors.VioletSoft, Color(0xFF94A3B8))
    } else {
        // Lavender-violet / silver exhale (strictly zero green per RFC 0002)
        listOf(VoidColors.VioletCore, VoidColors.VioletSoft, VoidColors.CyanHorizon)
    }

    val exhaleColors = if (accentOverride != null) {
        listOf(accentOverride, VoidColors.VioletSoft, Color(0xFF94A3B8))
    } else {
        listOf(VoidColors.VioletSoft, VoidColors.VioletCore, Color(0xFF94A3B8))
    }

    Canvas(modifier = modifier.size(size)) {
        val boxRadius = this.size.minDimension / 2f
        val unit = boxRadius / 64f // Exact mapping from desktop 128x128 viewBox
        val center = Offset(this.size.width / 2f, this.size.height / 2f)

        when (variant) {
            VoidSingularityVariant.AURORA_TIDE -> {
                val angle = phase * 2f * PI.toFloat()
                val wA = sin(angle)
                val wB = sin(angle * 0.68f + 1.1f)
                val mistScale = 0.995f + 0.045f * sin(angle - PI.toFloat() / 2f)

                val baseStart = Offset(
                    center.x + (-46f + wA * 20f) * unit,
                    center.y + (-46f - wB * 18f) * unit,
                )
                val baseEnd = Offset(
                    center.x + (46f + wA * 20f) * unit,
                    center.y + (46f - wB * 18f) * unit,
                )
                val ringBrush = Brush.linearGradient(spectralColors, start = baseStart, end = baseEnd)

                // Soft ambient halo
                drawCircle(
                    brush = ringBrush,
                    radius = 42f * unit,
                    center = center,
                    alpha = 0.34f,
                    style = Stroke(width = 9.5f * unit),
                )
                // Abyss core
                drawAbyssCore(center, 40.5f * unit)
                // Breathing silver core mist (A2: 0.95 <-> 1.04)
                drawSilverMist(center, 31f * unit * mistScale, alpha = 1f)
                // Primary ring
                drawCircle(
                    brush = ringBrush,
                    radius = 42f * unit,
                    center = center,
                    style = Stroke(width = 5.4f * unit),
                )
                // Drifting luminous crest wave
                val crestStart = Offset(
                    center.x + (48f * wB) * unit,
                    center.y + (-48f * cos(angle * 0.68f)) * unit,
                )
                val crestEnd = Offset(
                    center.x + (-48f * wB) * unit,
                    center.y + (48f * cos(angle * 0.68f)) * unit,
                )
                drawCircle(
                    brush = Brush.linearGradient(
                        colors = listOf(Color.Transparent, Color(0xFFE0D4FF), Color.Transparent),
                        start = crestStart,
                        end = crestEnd,
                    ),
                    radius = 42f * unit,
                    center = center,
                    alpha = 0.85f,
                    style = Stroke(width = 3.2f * unit),
                )
            }

            VoidSingularityVariant.SINGULARITY_PULSE -> {
                // Exact motion.css keyframes: 0% -> 26% -> 48% -> 72% -> 100%
                val ringScale = interpKeyframes(
                    t = phase,
                    stops = floatArrayOf(0f, 0.26f, 0.48f, 0.72f, 1f),
                    values = floatArrayOf(1f, 0.93f, 1.06f, 0.99f, 1f),
                )
                val mistScale = interpKeyframes(
                    t = phase,
                    stops = floatArrayOf(0f, 0.26f, 0.48f, 0.72f, 1f),
                    values = floatArrayOf(0.88f, 0.74f, 1.14f, 0.92f, 0.88f),
                )
                val mistAlpha = interpKeyframes(
                    t = phase,
                    stops = floatArrayOf(0f, 0.26f, 0.48f, 0.72f, 1f),
                    values = floatArrayOf(0.78f, 1.0f, 0.94f, 0.82f, 0.78f),
                )
                val exhaleScale = interpKeyframes(
                    t = phase,
                    stops = floatArrayOf(0f, 0.32f, 0.56f, 1f),
                    values = floatArrayOf(0.92f, 0.95f, 1.25f, 1.38f),
                )
                val exhaleAlpha = interpKeyframes(
                    t = phase,
                    stops = floatArrayOf(0f, 0.32f, 0.56f, 1f),
                    values = floatArrayOf(0.22f, 0.44f, 0.78f, 0f),
                )
                val sheenAlpha = interpKeyframes(
                    t = phase,
                    stops = floatArrayOf(0f, 0.48f, 1f),
                    values = floatArrayOf(0.28f, 0.92f, 0.28f),
                )

                val pStart = Offset(center.x - 44f * unit, center.y - 44f * unit)
                val pEnd = Offset(center.x + 44f * unit, center.y + 44f * unit)

                // Expanding lavender-violet / silver sonar exhale ring (zero green, zero spin)
                drawCircle(
                    brush = Brush.linearGradient(exhaleColors, start = pStart, end = pEnd),
                    radius = 44f * unit * exhaleScale,
                    center = center,
                    alpha = exhaleAlpha.coerceIn(0f, 1f),
                    style = Stroke(width = 2.6f * unit),
                )

                // Rhythmic compression stage
                scale(scale = ringScale, pivot = center) {
                    drawAbyssCore(center, 40.5f * unit)
                    drawSilverMist(center, 32f * unit * mistScale, alpha = mistAlpha.coerceIn(0f, 1f))
                    // Outer soft bloom
                    drawCircle(
                        brush = Brush.linearGradient(pulseRingColors, start = pStart, end = pEnd),
                        radius = 42f * unit,
                        center = center,
                        alpha = 0.36f,
                        style = Stroke(width = 9.2f * unit),
                    )
                    // Primary ring
                    drawCircle(
                        brush = Brush.linearGradient(pulseRingColors, start = pStart, end = pEnd),
                        radius = 42f * unit,
                        center = center,
                        style = Stroke(width = 5.2f * unit),
                    )
                    // Specular top sheen
                    drawCircle(
                        brush = Brush.linearGradient(
                            colors = listOf(Color.Transparent, Color(0xFFE2E8F0), Color.Transparent),
                            start = Offset(center.x - 44f * unit, center.y - 44f * unit),
                            end = Offset(center.x + 44f * unit, center.y),
                        ),
                        radius = 42f * unit,
                        center = center,
                        alpha = sheenAlpha.coerceIn(0f, 1f),
                        style = Stroke(width = 2.8f * unit),
                    )
                }
            }

            VoidSingularityVariant.GRAVITATIONAL_PULL -> {
                val pStart = Offset(center.x - 44f * unit, center.y - 44f * unit)
                val pEnd = Offset(center.x + 44f * unit, center.y + 44f * unit)
                val pullColors = if (accentOverride != null) {
                    listOf(accentOverride, VoidColors.CyanHorizon, VoidColors.VioletSoft)
                } else {
                    listOf(VoidColors.VioletCore, VoidColors.CyanHorizon, VoidColors.TealCaustic)
                }
                val pullBrush = Brush.linearGradient(pullColors, start = pStart, end = pEnd)

                // Three staggered concentric rings collapsing inward (zero spin)
                for (i in 0 until 3) {
                    val t = (phase + i / 3f) % 1f
                    val waveScale = interpKeyframes(
                        t = t,
                        stops = floatArrayOf(0f, 1f),
                        values = floatArrayOf(1.44f, 0.92f),
                    )
                    val waveAlpha = interpKeyframes(
                        t = t,
                        stops = floatArrayOf(0f, 0.28f, 0.82f, 1f),
                        values = floatArrayOf(0f, 0.78f, 0.55f, 0f),
                    )
                    drawCircle(
                        brush = pullBrush,
                        radius = 42f * unit * waveScale,
                        center = center,
                        alpha = waveAlpha.coerceIn(0f, 1f),
                        style = Stroke(width = 2.8f * unit),
                    )
                }

                val mistT = sin(phase * 2f * PI.toFloat()) * 0.5f + 0.5f
                val mistScale = 0.84f + mistT * (1.12f - 0.84f)
                val mistAlpha = 0.72f + mistT * (1.0f - 0.72f)
                val horizonAlpha = 0.65f + (sin(phase * 3f * PI.toFloat()) * 0.5f + 0.5f) * 0.35f

                drawAbyssCore(center, 38f * unit)
                drawSilverMist(center, 28f * unit * mistScale, alpha = mistAlpha.coerceIn(0f, 1f))
                drawCircle(
                    brush = pullBrush,
                    radius = 39.5f * unit,
                    center = center,
                    alpha = horizonAlpha.coerceIn(0f, 1f),
                    style = Stroke(width = 4.6f * unit),
                )
            }
        }
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawAbyssCore(
    center: Offset,
    radius: Float,
) {
    drawCircle(
        brush = Brush.radialGradient(
            colorStops = arrayOf(
                0f to Color(0xFF020105),
                0.56f to Color(0xFF020105),
                0.86f to Color(0xFF0D0920),
                1f to Color(0xFF221647),
            ),
            center = center,
            radius = radius,
        ),
        radius = radius,
        center = center,
    )
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawSilverMist(
    center: Offset,
    radius: Float,
    alpha: Float,
) {
    drawCircle(
        brush = Brush.radialGradient(
            colorStops = arrayOf(
                0f to Color(0xF8F8FAFC),
                0.22f to Color(0xB3CBD5E1),
                0.54f to Color(0x5764748B),
                1f to Color.Transparent,
            ),
            center = center,
            radius = radius,
        ),
        radius = radius,
        center = center,
        alpha = alpha,
    )
}

private fun interpKeyframes(t: Float, stops: FloatArray, values: FloatArray): Float {
    val clamped = t.coerceIn(0f, 1f)
    for (i in 0 until stops.lastIndex) {
        val s0 = stops[i]
        val s1 = stops[i + 1]
        if (clamped <= s1) {
            val local = if (s1 > s0) (clamped - s0) / (s1 - s0) else 0f
            // Smoothstep easing for organic motion matching CSS ease-in-out / cubic-bezier
            val eased = local * local * (3f - 2f * local)
            return values[i] + (values[i + 1] - values[i]) * eased
        }
    }
    return values.last()
}
