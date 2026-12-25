package com.voidsecurity.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Nfc
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voidsecurity.app.data.MountedVaultUi
import com.voidsecurity.app.data.VoidSettingsState
import com.voidsecurity.app.ui.components.StatusPill
import com.voidsecurity.app.ui.components.VoidAnimatedLogo
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts
import com.voidsecurity.app.ui.theme.VoidThemeMode

@Composable
fun VoidDropScreen(
    onBack: () -> Unit,
    onScanDesktopQr: () -> Unit,
    onCreateDrop: () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 14.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
            }
            Spacer(Modifier.width(4.dp))
            Text("Void Drop", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.onBackground)
        }
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusPill("WebRTC E2EE v2", VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.14f))
            StatusPill("Envelope v3", VoidColors.VioletSoft, VoidColors.VioletCore.copy(alpha = 0.16f))
            StatusPill("RAM Only", VoidColors.TealCaustic, VoidColors.TealCaustic.copy(alpha = 0.14f))
        }
        Spacer(Modifier.height(22.dp))

        Box(
            modifier = Modifier
                .size(220.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(tokens.glassBg)
                .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.45f), RoundedCornerShape(24.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                VoidAnimatedLogo(size = 84.dp, pulseActive = true)
                Spacer(Modifier.height(10.dp))
                Text("Zero Server Persistence", style = MaterialTheme.typography.labelLarge, color = VoidColors.ObsidianTextPrimary)
                Text("AES-256-GCM + SHA-256", fontFamily = VoidFonts.Mono, fontSize = 11.sp, color = VoidColors.CyanHorizon)
            }
        }
        Spacer(Modifier.height(24.dp))
        Text(
            "Beam ephemeral notes or files directly between Void Desktop and your phone over end-to-end encrypted WebRTC.",
            style = MaterialTheme.typography.bodyMedium,
            color = tokens.textSoft,
        )
        Spacer(Modifier.height(20.dp))
        Button(
            onClick = onScanDesktopQr,
            modifier = Modifier.fillMaxWidth().height(50.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = VoidColors.VioletCore, contentColor = Color.White),
        ) {
            Icon(Icons.Outlined.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Scan Desktop Drop QR")
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = onCreateDrop,
            modifier = Modifier.fillMaxWidth().height(48.dp),
            shape = RoundedCornerShape(16.dp),
        ) {
            Icon(Icons.Outlined.QrCode2, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Send Ephemeral Drop from Phone")
        }
    }
}

@Composable
fun AutofillInlinePreviewScreen(onBack: () -> Unit) {
    val tokens = LocalVoidTokens.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(horizontal = 20.dp, vertical = 18.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
            }
            Text("Android Autofill", style = MaterialTheme.typography.headlineMedium)
        }
        Spacer(Modifier.height(16.dp))

        // Mock browser login card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(tokens.glassBg)
                .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
                .padding(18.dp),
        ) {
            Text("github.com/login", fontFamily = VoidFonts.Mono, fontSize = 12.sp, color = tokens.textFaint)
            Spacer(Modifier.height(12.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color(0xFF08070D))
                    .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.55f), RoundedCornerShape(12.dp))
                    .padding(14.dp),
            ) {
                Text("alex@example.com", fontFamily = VoidFonts.Mono, color = VoidColors.ObsidianTextPrimary)
            }
            Spacer(Modifier.height(10.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color(0xFF08070D))
                    .border(1.dp, tokens.borderHair, RoundedCornerShape(12.dp))
                    .padding(14.dp),
            ) {
                Text("••••••••••••••••", fontFamily = VoidFonts.Mono, color = tokens.textSoft)
            }
        }

        Spacer(Modifier.height(18.dp))
        Text("KEYBOARD INLINE SUGGESTION (API 30+)", style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
        Spacer(Modifier.height(10.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(Color(0xFF100E18))
                .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.45f), RoundedCornerShape(18.dp))
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            VoidAnimatedLogo(size = 28.dp)
            Column(modifier = Modifier.weight(1f)) {
                Text("Void · github.com", style = MaterialTheme.typography.labelLarge, color = VoidColors.ObsidianTextPrimary)
                Text("alex@example.com · age PIV", fontFamily = VoidFonts.Mono, fontSize = 11.sp, color = VoidColors.CyanHorizon)
            }
            StatusPill("Tap YubiKey", VoidColors.TealCaustic, VoidColors.TealCaustic.copy(alpha = 0.14f))
        }
        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusPill("Post-fill TOTP copy", VoidColors.VioletSoft, VoidColors.VioletCore.copy(alpha = 0.16f))
            StatusPill("30s purge", VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.14f))
        }
    }
}

@Composable
fun SettingsScreen(
    settings: VoidSettingsState,
    themeMode: VoidThemeMode,
    mountedVaults: List<MountedVaultUi> = emptyList(),
    hardwareSshPublicKey: String = "",
    onBack: () -> Unit,
    onUpdateSettings: (VoidSettingsState) -> Unit,
    onCycleTheme: () -> Unit,
    onAddVault: () -> Unit = {},
    onRemoveVault: (String) -> Unit = {},
    onCopySshKey: () -> Unit = {},
) {
    val tokens = LocalVoidTokens.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
            }
            Text("Settings", style = MaterialTheme.typography.headlineMedium)
        }
        Spacer(Modifier.height(12.dp))

        SettingCard("Security & Biometrics") {
            SettingToggleRow(
                icon = { Icon(Icons.Outlined.Lock, null, tint = VoidColors.VioletSoft) },
                title = "Screen-Capture Protection (FLAG_SECURE)",
                subtitle = "Blocks screenshots, recording & recents preview",
                checked = settings.flagSecureEnabled,
                onCheckedChange = { onUpdateSettings(settings.copy(flagSecureEnabled = it)) },
            )
            Spacer(Modifier.height(10.dp))
            SettingToggleRow(
                icon = { Icon(Icons.Outlined.Fingerprint, null, tint = VoidColors.TealCaustic) },
                title = "Biometric-Sealed VoidNative Index",
                subtitle = "Caches non-secret lookup paths only in StrongBox",
                checked = settings.sealedIndexCacheEnabled,
                onCheckedChange = { onUpdateSettings(settings.copy(sealedIndexCacheEnabled = it)) },
            )
            Spacer(Modifier.height(10.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("App Lock Timeout", style = MaterialTheme.typography.bodyMedium)
                StatusPill(settings.appLockTimeout.label, VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.14f))
            }
            Spacer(Modifier.height(8.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("PIN Storage Policy", style = MaterialTheme.typography.bodyMedium)
                StatusPill(settings.pinStorageMode.name, VoidColors.VioletSoft, VoidColors.VioletCore.copy(alpha = 0.16f))
            }
            Spacer(Modifier.height(8.dp))
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Clipboard Auto-Purge", style = MaterialTheme.typography.bodyMedium)
                StatusPill("${settings.clipboardPurgeSeconds}s (EXTRA_IS_SENSITIVE)", VoidColors.SuccessTeal, VoidColors.SuccessTeal.copy(alpha = 0.14f))
            }
        }

        Spacer(Modifier.height(14.dp))
        SettingCard("Appearance") {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column {
                    Text("Theme Mode", style = MaterialTheme.typography.bodyLarge)
                    Text("Obsidian Dark · Light · AMOLED Black · System", style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
                }
                OutlinedButton(onClick = onCycleTheme, shape = RoundedCornerShape(12.dp)) {
                    Text(themeMode.name)
                }
            }
        }

        Spacer(Modifier.height(14.dp))
        SettingCard("Vaults (${mountedVaults.size})") {
            if (mountedVaults.isEmpty()) {
                Text(
                    "No vaults connected yet.",
                    style = MaterialTheme.typography.bodySmall,
                    color = tokens.textSoft,
                )
            } else {
                mountedVaults.forEach { vault ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(vault.alias, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "${vault.kind.label} · ${vault.remoteUrl.ifBlank { "Local only" }}",
                                style = MaterialTheme.typography.labelSmall,
                                color = tokens.textFaint,
                            )
                        }
                        OutlinedButton(
                            onClick = { onRemoveVault(vault.id) },
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Text("Remove", color = VoidColors.AlertRose, fontSize = 12.sp)
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = onAddVault,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
            ) {
                Text("+ Add Vault")
            }
        }

        if (hardwareSshPublicKey.isNotBlank()) {
            Spacer(Modifier.height(14.dp))
            SettingCard("Hardware SSH Public Key") {
                Text(
                    hardwareSshPublicKey,
                    fontFamily = VoidFonts.Mono,
                    fontSize = 10.sp,
                    color = VoidColors.CyanHorizon,
                    maxLines = 3,
                )
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onCopySshKey,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("Copy Public SSH Key")
                }
            }
        }
    }
}

@Composable
private fun SettingCard(title: String, content: @Composable () -> Unit) {
    val tokens = LocalVoidTokens.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(16.dp),
    ) {
        Text(title.uppercase(), style = MaterialTheme.typography.labelSmall, color = tokens.textFaint, letterSpacing = 0.8.sp)
        Spacer(Modifier.height(12.dp))
        content()
    }
}

@Composable
private fun SettingToggleRow(
    icon: @Composable () -> Unit,
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    val tokens = LocalVoidTokens.current
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        icon()
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium)
            Text(subtitle, style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
