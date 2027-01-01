package com.voidsecurity.app.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Nfc
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.voidsecurity.app.data.GatekeeperRequest
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts

/**
 * Glassmorphic Obsidian **Void NFC Gatekeeper Sheet** with an explicit 2-step flow:
 * - Phase 1: Enter PIN (stays above the soft keyboard with visibility toggle & RAM remember option)
 * - Phase 2: Hold YubiKey to phone (keyboard hidden, live NFC/USB status & instant retry on errors)
 */
@Composable
fun NfcGatekeeperSheetContent(
    request: GatekeeperRequest,
    onBiometricUnlock: () -> Unit,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
    pinValue: String? = null,
    onPinValueChange: ((String) -> Unit)? = null,
    rememberInRamValue: Boolean? = null,
    onRememberInRamChange: ((Boolean) -> Unit)? = null,
) {
    val tokens = LocalVoidTokens.current
    val keyboardController = LocalSoftwareKeyboardController.current
    var localManualPin by remember { mutableStateOf("") }
    var showPin by remember { mutableStateOf(false) }
    var localRememberInRam by remember { mutableStateOf(true) }
    val effectivePin = pinValue ?: localManualPin
    val effectiveRemember = rememberInRamValue ?: localRememberInRam
    val lockoutDanger = request.remainingPinAttempts <= 1

    LaunchedEffect(request.isListeningForYubiKey) {
        if (request.isListeningForYubiKey) {
            keyboardController?.hide()
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .imePadding()
            .clip(RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp))
            .background(Color(0xFF100E18))
            .border(
                width = 1.dp,
                color = when {
                    lockoutDanger -> VoidColors.AlertRose.copy(alpha = 0.55f)
                    request.isListeningForYubiKey -> VoidColors.CyanHorizon.copy(alpha = 0.65f)
                    else -> tokens.borderStrong
                },
                shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            )
            .verticalScroll(rememberScrollState())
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
        Spacer(Modifier.height(14.dp))

        // Prominent step indicator pill distinguishing Phase 1 (Enter PIN) vs Phase 2 (NFC Active)
        if (request.isListeningForYubiKey) {
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(VoidColors.CyanHorizon.copy(alpha = 0.16f))
                    .border(1.dp, VoidColors.CyanHorizon.copy(alpha = 0.55f), RoundedCornerShape(50))
                    .padding(horizontal = 12.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Nfc,
                    contentDescription = null,
                    tint = VoidColors.CyanHorizon,
                    modifier = Modifier.size(14.dp),
                )
                Text(
                    text = if (request.isDecrypting) {
                        "YUBIKEY CONNECTED · DECRYPTING"
                    } else {
                        "STEP 2 OF 2 · NFC ACTIVE — TAP NOW"
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = VoidColors.CyanHorizon,
                )
            }
        } else {
            StatusPill(
                text = "STEP 1 OF 2 · ENTER PIN",
                color = tokens.textSoft,
                background = tokens.glassBg,
            )
        }

        Spacer(Modifier.height(10.dp))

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

        Spacer(Modifier.height(16.dp))
        VoidAnimatedLogo(
            size = if (request.isListeningForYubiKey || request.isDecrypting) 96.dp else 52.dp,
            variant = when {
                request.isDecrypting -> VoidSingularityVariant.GRAVITATIONAL_PULL
                request.isListeningForYubiKey -> VoidSingularityVariant.SINGULARITY_PULSE
                else -> VoidSingularityVariant.AURORA_TIDE
            },
            accentOverride = when {
                lockoutDanger || !request.errorText.isNullOrBlank() -> VoidColors.AlertRose
                else -> null
            },
        )
        Spacer(Modifier.height(12.dp))

        Text(
            text = if (request.isListeningForYubiKey) {
                "Hold YubiKey to Phone"
            } else {
                "Enter ${request.applet.badgeText} PIN"
            },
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
            text = when {
                request.isListeningForYubiKey -> {
                    request.statusText ?: "NFC & USB-C active. Hold your YubiKey steady against the back of your phone."
                }
                effectivePin.isNotBlank() -> {
                    "Tap Next or hold your YubiKey to the back of your phone now."
                }
                else -> {
                    "Enter your PIN first before tapping your YubiKey."
                }
            },
            style = MaterialTheme.typography.bodySmall,
            color = tokens.textSoft,
            textAlign = TextAlign.Center,
        )

        if (!request.isListeningForYubiKey && !request.earlyTapHint.isNullOrBlank() && request.errorText.isNullOrBlank()) {
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(VoidColors.CyanHorizon.copy(alpha = 0.14f))
                    .border(1.dp, VoidColors.CyanHorizon.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.Nfc, contentDescription = null, tint = VoidColors.CyanHorizon, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = request.earlyTapHint,
                    style = MaterialTheme.typography.bodySmall,
                    color = VoidColors.ObsidianTextPrimary,
                )
            }
        }

        if (!request.errorText.isNullOrBlank()) {
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(VoidColors.AlertRose.copy(alpha = 0.14f))
                    .border(1.dp, VoidColors.AlertRose.copy(alpha = 0.50f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.ErrorOutline, contentDescription = null, tint = VoidColors.AlertRose, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = request.errorText,
                    style = MaterialTheme.typography.bodySmall,
                    color = VoidColors.ObsidianTextPrimary,
                )
            }
        }

        if (lockoutDanger) {
            Spacer(Modifier.height(12.dp))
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
        } else if (request.isListeningForYubiKey) {
            Spacer(Modifier.height(14.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(VoidColors.VioletCore.copy(alpha = 0.14f))
                    .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.35f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.Nfc, contentDescription = null, tint = VoidColors.VioletSoft, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Text(
                    text = "Keep the YubiKey pressed flat against the NFC antenna until you feel a confirmation vibration.",
                    style = MaterialTheme.typography.bodySmall,
                    color = VoidColors.ObsidianTextPrimary,
                )
            }
            Spacer(Modifier.height(16.dp))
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
                OutlinedButton(
                    onClick = request.onBackToPin,
                    modifier = Modifier.weight(1f).height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Change PIN")
                }
            }
        } else {
            Spacer(Modifier.height(16.dp))
            if (request.hasCachedPin) {
                Button(
                    onClick = {
                        keyboardController?.hide()
                        onBiometricUnlock()
                    },
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = VoidColors.ObsidianTextPrimary,
                        contentColor = Color(0xFF0B0A10),
                    ),
                ) {
                    Icon(Icons.Outlined.Fingerprint, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Use Saved PIN & Tap", style = MaterialTheme.typography.labelLarge)
                }
                Spacer(Modifier.height(10.dp))
                Text("or enter a new PIN below", style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
                Spacer(Modifier.height(8.dp))
            }

            OutlinedTextField(
                value = effectivePin,
                onValueChange = { next ->
                    localManualPin = next
                    onPinValueChange?.invoke(next)
                },
                label = { Text("${request.applet.badgeText} PIN") },
                visualTransformation = if (showPin) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showPin = !showPin }) {
                        Icon(
                            imageVector = if (showPin) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                            contentDescription = if (showPin) "Hide PIN" else "Show PIN",
                            tint = tokens.textSoft,
                        )
                    }
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.NumberPassword,
                    imeAction = ImeAction.Done,
                ),
                keyboardActions = KeyboardActions(
                    onDone = {
                        if (effectivePin.isNotBlank()) {
                            keyboardController?.hide()
                            request.onStartListening(effectivePin, effectiveRemember)
                        }
                    },
                ),
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = VoidFonts.Mono),
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
            )
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .clickable {
                        val next = !effectiveRemember
                        localRememberInRam = next
                        onRememberInRamChange?.invoke(next)
                    }
                    .padding(vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(
                    checked = effectiveRemember,
                    onCheckedChange = { next ->
                        localRememberInRam = next
                        onRememberInRamChange?.invoke(next)
                    },
                    colors = CheckboxDefaults.colors(checkedColor = VoidColors.VioletCore),
                )
                Text(
                    text = "Remember PIN until screen locks (RAM only)",
                    style = MaterialTheme.typography.bodySmall,
                    color = tokens.textSoft,
                )
            }
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onCancel,
                    modifier = Modifier.weight(1f).height(48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text("Cancel")
                }
                Button(
                    onClick = {
                        keyboardController?.hide()
                        request.onStartListening(effectivePin, effectiveRemember)
                    },
                    enabled = effectivePin.isNotBlank(),
                    modifier = Modifier.weight(1.4f).height(48.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = VoidColors.VioletCore,
                        contentColor = Color.White,
                    ),
                ) {
                    Icon(Icons.Outlined.Nfc, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Next: Tap YubiKey")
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
