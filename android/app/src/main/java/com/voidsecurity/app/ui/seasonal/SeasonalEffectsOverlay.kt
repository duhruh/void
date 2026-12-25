package com.voidsecurity.app.ui.seasonal

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import java.time.LocalDate
import kotlin.math.sin
import kotlin.random.Random

enum class SeasonalEffectsMode { FULL, SUBTLE, OFF }

enum class ActiveHoliday(val displayName: String, val accentColor: Color) {
    NONE("None", Color.Transparent),
    WINTER_FROST("Winter Frost", Color(0xFFBAE6FD)),
    VALENTINES("Valentine's", Color(0xFFFDA4AF)),
    SPRING_BLOSSOM("Spring Blossom", Color(0xFFF9A8D4)),
    AUTUMN("Autumn Drift", Color(0xFFFDBA74)),
    HALLOWEEN("Halloween", Color(0xFFC084FC)),
}

fun detectActiveHoliday(today: LocalDate = LocalDate.now()): ActiveHoliday = when (today.monthValue) {
    12, 1 -> ActiveHoliday.WINTER_FROST
    2 -> if (today.dayOfMonth in 10..16) ActiveHoliday.VALENTINES else ActiveHoliday.NONE
    4 -> ActiveHoliday.SPRING_BLOSSOM
    10 -> if (today.dayOfMonth >= 20) ActiveHoliday.HALLOWEEN else ActiveHoliday.AUTUMN
    11 -> ActiveHoliday.AUTUMN
    else -> ActiveHoliday.NONE
}

private data class Particle(val xFrac: Float, val yOffset: Float, val radius: Float, val speed: Float, val drift: Float)

/**
 * Lightweight Compose Canvas seasonal overlay ported from Void Desktop (`src/renderer/seasonal/`).
 * Always disabled (`OFF`) during marketing screenshot captures.
 */
@Composable
fun SeasonalEffectsOverlay(
    mode: SeasonalEffectsMode,
    holiday: ActiveHoliday = detectActiveHoliday(),
    modifier: Modifier = Modifier,
) {
    if (mode == SeasonalEffectsMode.OFF || holiday == ActiveHoliday.NONE) return

    val count = if (mode == SeasonalEffectsMode.SUBTLE) 12 else 26
    val particles = remember(count, holiday) {
        val rng = Random(holiday.ordinal * 1337)
        List(count) {
            Particle(
                xFrac = rng.nextFloat(),
                yOffset = rng.nextFloat(),
                radius = 1.6f + rng.nextFloat() * 3.0f,
                speed = 0.45f + rng.nextFloat() * 0.9f,
                drift = rng.nextFloat() * 6.28f,
            )
        }
    }

    val transition = rememberInfiniteTransition(label = "void-seasonal")
    val phase by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(14_000, easing = LinearEasing), RepeatMode.Restart),
        label = "particle-phase",
    )

    val alpha = if (mode == SeasonalEffectsMode.SUBTLE) 0.16f else 0.30f
    Canvas(modifier = modifier.fillMaxSize()) {
        particles.forEach { p ->
            val y = ((p.yOffset + phase * p.speed) % 1f) * size.height
            val x = (p.xFrac * size.width) + sin(phase * 6.28f + p.drift) * 14f
            drawCircle(
                color = holiday.accentColor.copy(alpha = alpha),
                radius = p.radius.dp.toPx(),
                center = Offset(x, y),
            )
        }
    }
}
