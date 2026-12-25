package com.voidsecurity.app.ui.screens

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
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
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voidsecurity.app.data.MountedVaultUi
import com.voidsecurity.app.data.VaultKindUi
import com.voidsecurity.app.data.VoidSettingsState
import com.voidsecurity.app.drop.VoidDropCrypto
import com.voidsecurity.app.ui.components.StatusPill
import com.voidsecurity.app.ui.components.VoidAnimatedLogo
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts
import com.voidsecurity.app.ui.theme.VoidThemeMode
import com.voidsecurity.core.hardware.AppLockTimeout
import com.voidsecurity.core.hardware.PinStorageMode

@Composable
fun VoidDropScreen(
    scannedDrop: VoidDropCrypto.ParsedDropLink? = null,
    dropError: String? = null,
    onBack: () -> Unit,
    onScanDesktopQr: () -> Unit,
    onSubmitDropLink: (String) -> Unit = {},
    onOpenDropUrl: (String) -> Unit = {},
    onCopyText: (label: String, value: String) -> Unit = { _, _ -> },
    onShareText: (String) -> Unit = {},
) {
    val tokens = LocalVoidTokens.current
    var manualLink by remember { mutableStateOf("") }
    var showComposer by remember { mutableStateOf(false) }
    var draftNote by remember { mutableStateOf("") }
    var activeShareUrl by remember { mutableStateOf<String?>(null) }
    var activeQrBitmap by remember { mutableStateOf<Bitmap?>(null) }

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
        Spacer(Modifier.height(20.dp))

        Box(
            modifier = Modifier
                .size(196.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(tokens.glassBg)
                .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.45f), RoundedCornerShape(24.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                VoidAnimatedLogo(size = 76.dp, pulseActive = true)
                Spacer(Modifier.height(10.dp))
                Text("Zero Server Persistence", style = MaterialTheme.typography.labelLarge, color = VoidColors.ObsidianTextPrimary)
                Text("AES-256-GCM + SHA-256", fontFamily = VoidFonts.Mono, fontSize = 11.sp, color = VoidColors.CyanHorizon)
            }
        }
        Spacer(Modifier.height(18.dp))
        Text(
            "Scan a QR code from Void Desktop to receive an encrypted drop, or compose an ephemeral AES-256-GCM drop from RAM.",
            style = MaterialTheme.typography.bodyMedium,
            color = tokens.textSoft,
        )
        Spacer(Modifier.height(18.dp))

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
            onClick = { showComposer = !showComposer },
            modifier = Modifier.fillMaxWidth().height(48.dp),
            shape = RoundedCornerShape(16.dp),
        ) {
            Icon(Icons.Outlined.QrCode2, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(if (showComposer) "Hide Drop Composer" else "Send Ephemeral Drop from Phone")
        }

        // Manual link paste fallback
        Spacer(Modifier.height(16.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = manualLink,
                onValueChange = { manualLink = it },
                placeholder = { Text("Or paste Desktop Drop link", fontSize = 13.sp) },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = tokens.glassBg,
                    unfocusedContainerColor = tokens.glassBg,
                    focusedBorderColor = VoidColors.VioletSoft.copy(alpha = 0.65f),
                    unfocusedBorderColor = tokens.borderHair,
                ),
                modifier = Modifier.weight(1f),
            )
            OutlinedButton(
                onClick = {
                    if (manualLink.isNotBlank()) {
                        onSubmitDropLink(manualLink)
                    }
                },
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.height(52.dp),
            ) {
                Text("Open")
            }
        }

        if (!dropError.isNullOrBlank()) {
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(VoidColors.AlertRose.copy(alpha = 0.14f))
                    .border(1.dp, VoidColors.AlertRose.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.ErrorOutline, contentDescription = null, tint = VoidColors.AlertRose, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(dropError, style = MaterialTheme.typography.bodySmall, color = VoidColors.ObsidianTextPrimary)
            }
        }

        if (scannedDrop != null) {
            Spacer(Modifier.height(14.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp))
                    .background(tokens.glassBg)
                    .border(1.dp, VoidColors.TealCaustic.copy(alpha = 0.5f), RoundedCornerShape(20.dp))
                    .padding(16.dp),
            ) {
                StatusPill("Drop Ready", VoidColors.TealCaustic, VoidColors.TealCaustic.copy(alpha = 0.14f))
                Spacer(Modifier.height(8.dp))
                Text(
                    "Session: ${scannedDrop.sessionId.take(12)}…",
                    fontFamily = VoidFonts.Mono,
                    fontSize = 12.sp,
                    color = VoidColors.ObsidianTextPrimary,
                )
                Text(
                    "Relay: ${scannedDrop.signalingUrl}",
                    fontFamily = VoidFonts.Mono,
                    fontSize = 10.5.sp,
                    color = tokens.textFaint,
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { onOpenDropUrl(scannedDrop.url) },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = VoidColors.VioletCore, contentColor = Color.White),
                    ) {
                        Icon(Icons.Outlined.OpenInBrowser, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Open Drop")
                    }
                    OutlinedButton(
                        onClick = { onCopyText("Void Drop Link", scannedDrop.url) },
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy link", modifier = Modifier.size(16.dp))
                    }
                }
            }
        }

        if (showComposer) {
            Spacer(Modifier.height(16.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp))
                    .background(tokens.glassBg)
                    .border(1.dp, tokens.borderStrong, RoundedCornerShape(20.dp))
                    .padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    "NEW EPHEMERAL DROP",
                    style = MaterialTheme.typography.labelSmall,
                    color = tokens.textFaint,
                    letterSpacing = 0.8.sp,
                    modifier = Modifier.align(Alignment.Start),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = draftNote,
                    onValueChange = { draftNote = it },
                    placeholder = { Text("Secret note or token (encrypted in RAM)") },
                    minLines = 2,
                    maxLines = 4,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = {
                        if (draftNote.isNotBlank()) {
                            val keyHex = VoidDropCrypto.generateAesKeyHex()
                            val sid = VoidDropCrypto.generateSessionId()
                            val payload = draftNote.toByteArray(Charsets.UTF_8)
                            VoidDropCrypto.encryptAesGcm(payload, keyHex)
                            payload.fill(0)
                            val shareUrl = VoidDropCrypto.buildDropShareUrl(sid, keyHex)
                            activeShareUrl = shareUrl
                            activeQrBitmap = VoidDropCrypto.createQrBitmap(shareUrl, 480)
                        }
                    },
                    enabled = draftNote.isNotBlank(),
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = VoidColors.VioletCore, contentColor = Color.White),
                ) {
                    Text("Encrypt & Generate QR")
                }

                if (activeQrBitmap != null && activeShareUrl != null) {
                    Spacer(Modifier.height(14.dp))
                    Box(
                        modifier = Modifier
                            .size(196.dp)
                            .clip(RoundedCornerShape(16.dp))
                            .background(Color.White)
                            .padding(8.dp),
                    ) {
                        Image(
                            bitmap = activeQrBitmap!!.asImageBitmap(),
                            contentDescription = "Encrypted Void Drop QR code",
                            modifier = Modifier.fillMaxSize(),
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = { onShareText(activeShareUrl!!) },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Share Link")
                        }
                        OutlinedButton(
                            onClick = {
                                draftNote = ""
                                activeShareUrl = null
                                activeQrBitmap = null
                            },
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Outlined.DeleteOutline, contentDescription = "Wipe from RAM", tint = VoidColors.AlertRose, modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(20.dp))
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
    onImportGpgKeyForVault: (String) -> Unit = {},
    onCopySshKey: () -> Unit = {},
) {
    val tokens = LocalVoidTokens.current
    val purgeOptions = listOf(15, 30, 60)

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
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .clickable {
                        val all = AppLockTimeout.entries
                        val next = all[(all.indexOf(settings.appLockTimeout) + 1) % all.size]
                        onUpdateSettings(settings.copy(appLockTimeout = next))
                    }
                    .padding(vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("App Lock Timeout", style = MaterialTheme.typography.bodyMedium)
                StatusPill(settings.appLockTimeout.label, VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.14f))
            }
            Spacer(Modifier.height(4.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .clickable {
                        val all = PinStorageMode.entries
                        val next = all[(all.indexOf(settings.pinStorageMode) + 1) % all.size]
                        onUpdateSettings(settings.copy(pinStorageMode = next))
                    }
                    .padding(vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("PIN Storage Policy", style = MaterialTheme.typography.bodyMedium)
                StatusPill(settings.pinStorageMode.name, VoidColors.VioletSoft, VoidColors.VioletCore.copy(alpha = 0.16f))
            }
            Spacer(Modifier.height(4.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .clickable {
                        val idx = purgeOptions.indexOf(settings.clipboardPurgeSeconds)
                        val next = purgeOptions[(idx + 1) % purgeOptions.size]
                        onUpdateSettings(settings.copy(clipboardPurgeSeconds = next))
                    }
                    .padding(vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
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
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (vault.kind == VaultKindUi.GOPASS_GPG) {
                                OutlinedButton(
                                    onClick = { onImportGpgKeyForVault(vault.id) },
                                    shape = RoundedCornerShape(10.dp),
                                ) {
                                    Text("Import GPG Key", fontSize = 11.sp)
                                }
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
        Spacer(Modifier.height(16.dp))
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
