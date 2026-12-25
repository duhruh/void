package com.voidsecurity.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Nfc
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.voidsecurity.app.data.GatekeeperRequest
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts

/**
 * Glassmorphic Obsidian **Void NFC Gatekeeper Sheet** — mobile counterpart to
 * `pinentry-void` & RFC 0001 Void Gatekeeper.
 */
@Composable
fun NfcGatekeeperSheetContent(
    request: GatekeeperRequest,
    onBiometricUnlock: () -> Unit,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalVoidTokens.current
    var manualPin by remember { mutableStateOf("") }
    val lockoutDanger = request.remainingPinAttempts <= 1
    val badgeColor = if (lockoutDanger) VoidColors.AlertRose else VoidColors.VioletSoft

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp))
            .background(Color(0xFF100E18))
            .border(
                width = 1.dp,
                color = if (lockoutDanger) VoidColors.AlertRose.copy(alpha = 0.55f) else tokens.borderStrong,
                shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            )
            .padding(horizontal = 24.dp, vertical = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Drag handle
        Box(
            modifier = Modifier
                .width(40.dp)
                .height(4.dp)
                .clip(RoundedCornerShape(50))
                .background(tokens.borderStrong),
        )
        Spacer(Modifier.height(16.dp))

        // Crypto & retry badges
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            StatusPill(
                text = request.applet.badgeText,
                color = VoidColors.VioletSoft,
                background = VoidColors.VioletCore.copy(alpha = 0.18f),
            )
            StatusPill(
                text = request.vaultKindLabel,
                color = VoidColors.CyanHorizon,
                background = VoidColors.CyanHorizon.copy(alpha = 0.14f),
            )
            StatusPill(
                text = "${request.remainingPinAttempts} PIN tries left",
                color = if (lockoutDanger) VoidColors.AlertRose else VoidColors.SuccessTeal,
                background = (if (lockoutDanger) VoidColors.AlertRose else VoidColors.SuccessTeal).copy(alpha = 0.14f),
            )
        }

        Spacer(Modifier.height(18.dp))
        VoidAnimatedLogo(
            size = 86.dp,
            pulseActive = true,
            accentOverride = if (lockoutDanger) VoidColors.AlertRose else null,
        )
        Spacer(Modifier.height(14.dp))

        Text(
            text = if (request.waitingForFido2Touch) "Hold YubiKey Steady" else "Tap Your YubiKey",
            style = MaterialTheme.typography.headlineMedium,
            color = VoidColors.ObsidianTextPrimary,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = request.entryPath,
            style = MaterialTheme.typography.labelMedium,
            color = VoidColors.CyanHorizon,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "${request.slotOrFingerprint} · ${request.transportLabel}",
            style = MaterialTheme.typography.labelSmall,
            color = tokens.textFaint,
        )

        if (lockoutDanger) {
            Spacer(Modifier.height(14.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(VoidColors.AlertRose.copy(alpha = 0.12f))
                    .border(1.dp, VoidColors.AlertRose.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.WarningAmber, contentDescription = null, tint = VoidColors.AlertRose, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Text(
                    text = "Lockout guard active: only ${request.remainingPinAttempts} PIN attempt left on ${request.applet.displayLabel}. Verify is blocked to protect your YubiKey.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = VoidColors.ObsidianTextPrimary,
                )
            }
        } else if (request.waitingForFido2Touch) {
            Spacer(Modifier.height(14.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(VoidColors.AlertAmber.copy(alpha = 0.12f))
                    .border(1.dp, VoidColors.AlertAmber.copy(alpha = 0.40f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.Nfc, contentDescription = null, tint = VoidColors.AlertAmber, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Text(
                    text = "CTAP2 hmac-secret active. Keep the YubiKey against the back of your phone until haptic confirmation.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = VoidColors.ObsidianTextPrimary,
                )
            }
        }

        Spacer(Modifier.height(16.dp))

        if (request.biometricReady && !lockoutDanger) {
            Button(
                onClick = onBiometricUnlock,
                modifier = Modifier.fillMaxWidth().height(50.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = VoidColors.ObsidianTextPrimary,
                    contentColor = Color(0xFF0B0A10),
                ),
            ) {
                Icon(Icons.Outlined.Fingerprint, contentDescription = null, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text("Unlock Sealed PIN with Biometrics", style = MaterialTheme.typography.labelLarge)
            }
            Spacer(Modifier.height(10.dp))
            Text("or enter PIN manually before tapping", style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
            Spacer(Modifier.height(8.dp))
        }

        if (!lockoutDanger) {
            OutlinedTextField(
                value = manualPin,
                onValueChange = { manualPin = it },
                label = { Text("${request.applet.badgeText} PIN") },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = VoidFonts.Mono),
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
            )
            Spacer(Modifier.height(14.dp))
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            OutlinedButton(
                onClick = onCancel,
                modifier = Modifier.weight(1f).height(46.dp),
                shape = RoundedCornerShape(14.dp),
            ) {
                Text("Cancel")
            }
            if (!lockoutDanger) {
                Button(
                    onClick = { request.onConfirm(manualPin.ifBlank { null }) },
                    modifier = Modifier.weight(1f).height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = VoidColors.VioletCore, contentColor = Color.White),
                ) {
                    Icon(Icons.Outlined.Shield, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Ready to Tap")
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
fun StatusPill(
    text: String,
    color: Color,
    background: Color,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(background)
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = color,
        )
    }
}
