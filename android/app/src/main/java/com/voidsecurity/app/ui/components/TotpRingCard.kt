package com.voidsecurity.app.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts
import kotlinx.coroutines.delay
import uniffi.void_core.computeTotp

@Composable
fun TotpRingCard(
    totpUri: String,
    onCopyCode: (String) -> Unit,
    modifier: Modifier = Modifier,
    fixedUnixSeconds: Long? = null,
) {
    val tokens = LocalVoidTokens.current
    var nowSeconds by remember(fixedUnixSeconds) {
        mutableLongStateOf(fixedUnixSeconds ?: (System.currentTimeMillis() / 1000L))
    }

    LaunchedEffect(fixedUnixSeconds) {
        if (fixedUnixSeconds != null) return@LaunchedEffect
        while (true) {
            delay(500L)
            nowSeconds = System.currentTimeMillis() / 1000L
        }
    }

    val totp = remember(totpUri, nowSeconds) {
        runCatching { computeTotp(totpUri, nowSeconds.toULong()) }.getOrNull()
    } ?: return

    val period = totp.period.toFloat().coerceAtLeast(1f)
    val progress = (totp.remainingSeconds.toFloat() / period).coerceIn(0f, 1f)
    val ringColor = if (totp.remainingSeconds <= 6u) VoidColors.AlertRose else VoidColors.CyanHorizon
    val formatted = if (totp.code.length == 6) {
        "${totp.code.take(3)} ${totp.code.takeLast(3)}"
    } else {
        totp.code
    }

    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(18.dp))
            .clickable { onCopyCode(totp.code) }
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(contentAlignment = Alignment.Center, modifier = Modifier.size(44.dp)) {
                Canvas(modifier = Modifier.size(44.dp)) {
                    drawCircle(
                        color = tokens.borderStrong,
                        style = Stroke(width = 3.5.dp.toPx()),
                    )
                    drawArc(
                        color = ringColor,
                        startAngle = -90f,
                        sweepAngle = 360f * progress,
                        useCenter = false,
                        style = Stroke(width = 3.5.dp.toPx(), cap = StrokeCap.Round),
                    )
                }
                Text(
                    text = "${totp.remainingSeconds}",
                    style = MaterialTheme.typography.labelMedium,
                    color = ringColor,
                )
            }
            Spacer(Modifier.width(14.dp))
            Column {
                Text(
                    text = "ONE-TIME CODE (TOTP)",
                    style = MaterialTheme.typography.labelSmall,
                    color = tokens.textFaint,
                    letterSpacing = 0.8.sp,
                )
                Text(
                    text = formatted,
                    fontFamily = VoidFonts.Mono,
                    fontSize = 24.sp,
                    color = MaterialTheme.colorScheme.onSurface,
                    letterSpacing = 2.sp,
                )
            }
        }
        Icon(
            imageVector = Icons.Outlined.ContentCopy,
            contentDescription = "Copy TOTP",
            tint = VoidColors.VioletSoft,
            modifier = Modifier.size(20.dp),
        )
    }
}
