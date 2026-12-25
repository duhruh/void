package com.voidsecurity.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Nfc
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voidsecurity.app.ui.components.StatusPill
import com.voidsecurity.app.ui.components.VoidAnimatedLogo
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts

@Composable
fun OnboardingScreen(
    hardwareSshPublicKey: String,
    deviceCode: String?,
    biometricSummary: String,
    onConnectGitHub: () -> Unit,
    onCopySshKey: () -> Unit,
    onOpenGitHubKeyPage: () -> Unit,
    onTapYubiKeyDiscover: () -> Unit,
    onFinishSetup: () -> Unit,
) {
    val tokens = LocalVoidTokens.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(10.dp))
        VoidAnimatedLogo(size = 76.dp, pulseActive = true)
        Spacer(Modifier.height(14.dp))
        Text("Void for Android", style = MaterialTheme.typography.headlineLarge, color = MaterialTheme.colorScheme.onBackground)
        Text(
            "One app for age PQ, YubiKey NFC & gopass.",
            style = MaterialTheme.typography.bodyMedium,
            color = tokens.textSoft,
        )
        Spacer(Modifier.height(22.dp))

        // Step 1: GitHub One-Tap Deploy Key (Device Flow)
        OnboardingStepCard(step = "01", title = "Connect GitHub (Deploy Key)") {
            Text(
                "Authorizes via GitHub Device Flow, uploads your StrongBox SSH key as a single-repo Deploy Key, then discards the OAuth token immediately.",
                style = MaterialTheme.typography.bodyMedium,
                color = tokens.textSoft,
            )
            if (!deviceCode.isNullOrBlank()) {
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(VoidColors.VioletCore.copy(alpha = 0.16f))
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("DEVICE CODE", style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
                    Text(deviceCode, fontFamily = VoidFonts.Mono, fontSize = 18.sp, color = VoidColors.CyanIce, letterSpacing = 2.sp)
                }
            }
            Spacer(Modifier.height(12.dp))
            Button(
                onClick = onConnectGitHub,
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = VoidColors.ObsidianTextPrimary,
                    contentColor = Color(0xFF0B0A10),
                ),
            ) {
                Icon(Icons.Outlined.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Connect with GitHub")
            }
        }

        Spacer(Modifier.height(14.dp))
        // Step 2: Universal Hardware SSH Key Fallback
        OnboardingStepCard(step = "02", title = "Or Add Hardware SSH Key") {
            Text(
                "Generated inside AndroidKeyStore StrongBox (non-extractable ECDSA P-256). Works with GitHub, GitLab, Gitea, and self-hosted Git.",
                style = MaterialTheme.typography.bodyMedium,
                color = tokens.textSoft,
            )
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color(0xFF08070D))
                    .border(1.dp, tokens.borderHair, RoundedCornerShape(12.dp))
                    .padding(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = hardwareSshPublicKey,
                    fontFamily = VoidFonts.Mono,
                    fontSize = 10.5.sp,
                    color = VoidColors.CyanHorizon,
                    maxLines = 2,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = onCopySshKey) {
                    Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy SSH key", tint = VoidColors.VioletSoft)
                }
            }
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = onOpenGitHubKeyPage,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
            ) {
                Icon(Icons.Outlined.OpenInBrowser, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Open GitHub Deploy Keys")
            }
        }

        Spacer(Modifier.height(14.dp))
        // Step 3: Triple-Applet YubiKey Discovery + Biometrics
        OnboardingStepCard(step = "03", title = "YubiKey NFC & Biometrics") {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusPill("PIV 82–95", VoidColors.VioletSoft, VoidColors.VioletCore.copy(alpha = 0.16f))
                StatusPill("FIDO2 hmac", VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.14f))
                StatusPill("OpenPGP DEC", VoidColors.TealCaustic, VoidColors.TealCaustic.copy(alpha = 0.14f))
            }
            Spacer(Modifier.height(10.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Fingerprint, contentDescription = null, tint = VoidColors.SuccessTeal, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(biometricSummary, style = MaterialTheme.typography.bodyMedium, color = tokens.textSoft)
            }
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = onTapYubiKeyDiscover,
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(14.dp),
            ) {
                Icon(Icons.Outlined.Nfc, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Tap YubiKey to Discover All Applets")
            }
        }

        Spacer(Modifier.height(20.dp))
        Button(
            onClick = onFinishSetup,
            modifier = Modifier.fillMaxWidth().height(50.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = VoidColors.VioletCore, contentColor = Color.White),
        ) {
            Icon(Icons.Outlined.CheckCircle, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Enter Vault")
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun OnboardingStepCard(
    step: String,
    title: String,
    content: @Composable () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusPill(step, VoidColors.VioletSoft, VoidColors.VioletCore.copy(alpha = 0.20f))
            Text(title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
        }
        Spacer(Modifier.height(10.dp))
        content()
    }
}
