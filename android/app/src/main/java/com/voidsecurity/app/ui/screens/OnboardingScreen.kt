package com.voidsecurity.app.ui.screens

import android.content.Context
import androidx.activity.compose.BackHandler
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
import androidx.compose.material.icons.automirrored.outlined.ArrowForward
import androidx.compose.material.icons.outlined.AddCircleOutline
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.CloudDownload
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Nfc
import androidx.compose.material.icons.outlined.OpenInBrowser
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voidsecurity.app.data.ImportedOpenPgpKey
import com.voidsecurity.app.data.OpenPgpKeyFetcher
import com.voidsecurity.app.data.VaultKindUi
import com.voidsecurity.app.ui.components.StatusPill
import com.voidsecurity.app.ui.components.VoidAnimatedLogo
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts
import com.voidsecurity.core.hardware.YubiKeyDiscoveryResult

data class OnboardingSubmission(
    val isExistingRepo: Boolean,
    val alias: String,
    val remoteUrl: String,
    val httpsToken: String,
    val kind: VaultKindUi,
    val useYubiKey: Boolean,
    val importedAgeIdentity: String,
    val manualRecipientOrGpgId: String,
    val importedGpgPublicKeyArmored: String = "",
)

@Composable
fun OnboardingScreen(
    hardwareSshPublicKey: String,
    githubDeviceFlowAvailable: Boolean,
    deviceCode: String?,
    githubStatus: String?,
    biometricSummary: String,
    yubiKeyDiscovery: YubiKeyDiscoveryResult?,
    isBusy: Boolean,
    errorMessage: String?,
    canDismiss: Boolean = false,
    importedGpgKey: ImportedOpenPgpKey? = null,
    gpgImportBusy: Boolean = false,
    gpgImportMessage: String? = null,
    isListeningForYubiKey: Boolean = false,
    nfcHint: String? = null,
    onDismiss: () -> Unit = {},
    onConnectGitHub: (remoteUrl: String) -> Unit,
    onCopySshKey: () -> Unit,
    onOpenGitHubKeyPage: (remoteUrl: String) -> Unit,
    onTapYubiKeyDiscover: () -> Unit,
    onCancelYubiKeyDiscovery: () -> Unit = {},
    onFetchGpgFromGitHub: (username: String, expectedFp: String?) -> Unit = { _, _ -> },
    onFetchGpgFromKeyserver: (fingerprint: String) -> Unit = {},
    onFetchGpgFromCardUrl: (url: String, expectedFp: String?) -> Unit = { _, _ -> },
    onPickGpgKeyFile: (expectedFp: String?) -> Unit = {},
    onPasteGpgPublicKey: (armored: String, expectedFp: String?) -> Unit = { _, _ -> },
    onClearGpgPublicKey: () -> Unit = {},
    onSubmit: (OnboardingSubmission) -> Unit,
) {
    val tokens = LocalVoidTokens.current

    var step by remember { mutableIntStateOf(0) }
    BackHandler(enabled = step > 0) {
        step -= 1
    }
    var isExistingRepo by remember { mutableStateOf(true) }
    var vaultAlias by remember { mutableStateOf("Personal") }
    var remoteUrl by remember { mutableStateOf("") }
    var useHttpsToken by remember { mutableStateOf(false) }
    var httpsToken by remember { mutableStateOf("") }

    var selectedKind by remember { mutableStateOf(VaultKindUi.VOID_NATIVE) }
    var useYubiKey by remember { mutableStateOf(false) }
    var importedAgeIdentity by remember { mutableStateOf("") }
    var manualRecipientOrGpgId by remember { mutableStateOf("") }
    var githubKeyUser by remember { mutableStateOf("") }
    var showPasteGpgKey by remember { mutableStateOf(false) }
    var pastedGpgKeyText by remember { mutableStateOf("") }

    LaunchedEffect(yubiKeyDiscovery) {
        val decFp = yubiKeyDiscovery?.openPgp?.decFingerprintHex
        if (!decFp.isNullOrBlank() && (manualRecipientOrGpgId.isBlank() || selectedKind == VaultKindUi.GOPASS_GPG)) {
            manualRecipientOrGpgId = decFp
        }
    }

    val inferredGitHubOwner = remember(remoteUrl) { OpenPgpKeyFetcher.extractGitHubOwner(remoteUrl) }
    LaunchedEffect(inferredGitHubOwner) {
        if (!inferredGitHubOwner.isNullOrBlank() && githubKeyUser.isBlank()) {
            githubKeyUser = inferredGitHubOwner
        }
    }

    val canAdvanceFromStep1 = !isExistingRepo || remoteUrl.trim().isNotBlank()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Top bar when adding an extra vault
        if (canDismiss) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onDismiss) {
                    Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
                }
                Text("Add Vault", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onBackground)
            }
        } else {
            Spacer(Modifier.height(10.dp))
        }

        VoidAnimatedLogo(size = 64.dp, pulseActive = true)
        Spacer(Modifier.height(12.dp))
        Text(
            text = if (canDismiss) "Connect a vault" else "Welcome to Void",
            style = MaterialTheme.typography.headlineLarge,
            color = MaterialTheme.colorScheme.onBackground,
        )
        Text(
            text = "Set up post-quantum age or OpenPGP in three steps.",
            style = MaterialTheme.typography.bodyMedium,
            color = tokens.textSoft,
        )

        Spacer(Modifier.height(18.dp))
        // Step indicator
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            listOf("1 · Source", "2 · Keys", "3 · Finish").forEachIndexed { idx, label ->
                val active = step == idx
                val done = step > idx
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(12.dp))
                        .background(
                            when {
                                active -> VoidColors.VioletCore.copy(alpha = 0.24f)
                                done -> VoidColors.TealCaustic.copy(alpha = 0.14f)
                                else -> tokens.glassBg
                            },
                        )
                        .border(
                            1.dp,
                            when {
                                active -> VoidColors.VioletSoft.copy(alpha = 0.65f)
                                done -> VoidColors.TealCaustic.copy(alpha = 0.45f)
                                else -> tokens.borderHair
                            },
                            RoundedCornerShape(12.dp),
                        )
                        .clickable {
                            if (idx <= step || (idx == 1 && canAdvanceFromStep1)) step = idx
                        }
                        .padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall,
                        color = when {
                            active -> VoidColors.VioletSoft
                            done -> VoidColors.TealCaustic
                            else -> tokens.textFaint
                        },
                    )
                }
            }
        }

        Spacer(Modifier.height(18.dp))

        when (step) {
            0 -> {
                // Step 1: Source & Git Sync
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    ChoiceCard(
                        icon = Icons.Outlined.CloudDownload,
                        title = "Existing Repo",
                        subtitle = "Clone from Git",
                        selected = isExistingRepo,
                        modifier = Modifier.weight(1f),
                        onClick = { isExistingRepo = true },
                    )
                    ChoiceCard(
                        icon = Icons.Outlined.AddCircleOutline,
                        title = "New Vault",
                        subtitle = "Start fresh",
                        selected = !isExistingRepo,
                        modifier = Modifier.weight(1f),
                        onClick = { isExistingRepo = false },
                    )
                }

                Spacer(Modifier.height(14.dp))
                WizardSectionCard(title = "Vault Details") {
                    OutlinedTextField(
                        value = vaultAlias,
                        onValueChange = { vaultAlias = it },
                        label = { Text("Vault name") },
                        placeholder = { Text("Personal") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        colors = fieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = remoteUrl,
                        onValueChange = { remoteUrl = it },
                        label = {
                            Text(if (isExistingRepo) "Git repository URL (required)" else "Git remote URL (optional)")
                        },
                        placeholder = { Text("git@github.com:username/vault.git") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        colors = fieldColors(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                if (isExistingRepo || remoteUrl.isNotBlank()) {
                    Spacer(Modifier.height(14.dp))
                    WizardSectionCard(title = "Git Authentication") {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TogglePill("Hardware SSH", !useHttpsToken) { useHttpsToken = false }
                            TogglePill("HTTPS Token", useHttpsToken) { useHttpsToken = true }
                        }
                        Spacer(Modifier.height(12.dp))
                        if (!useHttpsToken) {
                            Text(
                                "Non-extractable ECDSA P-256 key generated inside AndroidKeyStore. Add this public key to your Git host as a Deploy Key or SSH key.",
                                style = MaterialTheme.typography.bodySmall,
                                color = tokens.textSoft,
                            )
                            Spacer(Modifier.height(8.dp))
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
                                    fontSize = 10.sp,
                                    color = VoidColors.CyanHorizon,
                                    maxLines = 2,
                                    modifier = Modifier.weight(1f),
                                )
                                IconButton(onClick = onCopySshKey) {
                                    Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy SSH key", tint = VoidColors.VioletSoft)
                                }
                            }
                            Spacer(Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { onOpenGitHubKeyPage(remoteUrl) },
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(12.dp),
                                ) {
                                    Icon(Icons.Outlined.OpenInBrowser, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("GitHub Keys", fontSize = 12.sp)
                                }
                                if (githubDeviceFlowAvailable) {
                                    Button(
                                        onClick = { onConnectGitHub(remoteUrl) },
                                        modifier = Modifier.weight(1f),
                                        shape = RoundedCornerShape(12.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = VoidColors.ObsidianTextPrimary,
                                            contentColor = Color(0xFF0B0A10),
                                        ),
                                    ) {
                                        Icon(Icons.Outlined.Key, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Auto-Add", fontSize = 12.sp)
                                    }
                                }
                            }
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
                                    Text(deviceCode, fontFamily = VoidFonts.Mono, fontSize = 16.sp, color = VoidColors.CyanIce, letterSpacing = 2.sp)
                                }
                            }
                            if (!githubStatus.isNullOrBlank()) {
                                Spacer(Modifier.height(6.dp))
                                Text(githubStatus, style = MaterialTheme.typography.labelSmall, color = VoidColors.TealCaustic)
                            }
                        } else {
                            OutlinedTextField(
                                value = httpsToken,
                                onValueChange = { httpsToken = it },
                                label = { Text("Personal Access Token") },
                                placeholder = { Text("ghp_... or glpat-...") },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                shape = RoundedCornerShape(14.dp),
                                colors = fieldColors(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                "Sealed inside AndroidKeyStore for HTTPS clone and sync.",
                                style = MaterialTheme.typography.labelSmall,
                                color = tokens.textFaint,
                            )
                        }
                    }
                }
            }

            1 -> {
                // Step 2: Encryption Format & Key Setup
                WizardSectionCard(title = "Encryption Format") {
                    Text(
                        if (isExistingRepo) {
                            "Existing repos are auto-detected on clone. Choose a fallback if needed."
                        } else {
                            "Pick how secrets are encrypted inside your vault."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = tokens.textSoft,
                    )
                    Spacer(Modifier.height(10.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        FormatRow(
                            title = "Void Native PQ (age)",
                            badge = "Recommended",
                            subtitle = "Post-quantum mlkem768x25519 with opaque UUID filenames.",
                            selected = selectedKind == VaultKindUi.VOID_NATIVE,
                            onClick = { selectedKind = VaultKindUi.VOID_NATIVE },
                        )
                        FormatRow(
                            title = "Age + Git (.age)",
                            badge = "Standard",
                            subtitle = "Compatible with age, rage, and gopass --crypto age.",
                            selected = selectedKind == VaultKindUi.AGE_GIT,
                            onClick = { selectedKind = VaultKindUi.AGE_GIT },
                        )
                        FormatRow(
                            title = "OpenPGP / gopass (.gpg)",
                            badge = "Legacy",
                            subtitle = "Decrypts existing .gpg stores over YubiKey OpenPGP NFC.",
                            selected = selectedKind == VaultKindUi.GOPASS_GPG,
                            onClick = { selectedKind = VaultKindUi.GOPASS_GPG },
                        )
                    }
                }

                Spacer(Modifier.height(14.dp))
                WizardSectionCard(title = "Key Protection") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        ChoiceCard(
                            icon = Icons.Outlined.Smartphone,
                            title = "No YubiKey",
                            subtitle = "On-device sealed key",
                            selected = !useYubiKey,
                            modifier = Modifier.weight(1f),
                            onClick = { useYubiKey = false },
                        )
                        ChoiceCard(
                            icon = Icons.Outlined.Nfc,
                            title = "With YubiKey",
                            subtitle = "NFC or USB-C",
                            selected = useYubiKey,
                            modifier = Modifier.weight(1f),
                            onClick = { useYubiKey = true },
                        )
                    }

                    Spacer(Modifier.height(12.dp))
                    if (!useYubiKey) {
                        if (selectedKind == VaultKindUi.GOPASS_GPG) {
                            OutlinedTextField(
                                value = manualRecipientOrGpgId,
                                onValueChange = { manualRecipientOrGpgId = it },
                                label = { Text("GPG Key ID or Fingerprint") },
                                placeholder = { Text("0xABCD1234...") },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                colors = fieldColors(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        } else if (!isExistingRepo) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Outlined.Fingerprint, contentDescription = null, tint = VoidColors.SuccessTeal, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    "Void will generate a fresh post-quantum age1pq1 keypair and seal the secret key inside AndroidKeyStore.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = tokens.textSoft,
                                )
                            }
                            Spacer(Modifier.height(10.dp))
                            OutlinedTextField(
                                value = manualRecipientOrGpgId,
                                onValueChange = { manualRecipientOrGpgId = it },
                                label = { Text("Additional public recipient (optional)") },
                                placeholder = { Text("age1pq1... or age1...") },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                colors = fieldColors(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        } else {
                            OutlinedTextField(
                                value = importedAgeIdentity,
                                onValueChange = { importedAgeIdentity = it },
                                label = { Text("age secret key (AGE-SECRET-KEY-...)") },
                                placeholder = { Text("Optional now; sealed in AndroidKeyStore") },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                shape = RoundedCornerShape(14.dp),
                                colors = fieldColors(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    } else {
                        if (isListeningForYubiKey) {
                            Button(
                                onClick = onCancelYubiKeyDiscovery,
                                modifier = Modifier.fillMaxWidth().height(46.dp),
                                shape = RoundedCornerShape(14.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = VoidColors.VioletCore,
                                    contentColor = Color.White,
                                ),
                            ) {
                                Icon(Icons.Outlined.Nfc, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Listening for YubiKey… (Tap to Cancel)")
                            }
                            Spacer(Modifier.height(8.dp))
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(VoidColors.CyanHorizon.copy(alpha = 0.14f))
                                    .border(1.dp, VoidColors.CyanHorizon.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(Icons.Outlined.Nfc, contentDescription = null, tint = VoidColors.CyanHorizon, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "NFC & USB-C active — hold your YubiKey flat against the back of your phone.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = VoidColors.ObsidianTextPrimary,
                                )
                            }
                        } else {
                            OutlinedButton(
                                onClick = onTapYubiKeyDiscover,
                                modifier = Modifier.fillMaxWidth().height(46.dp),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                Icon(Icons.Outlined.Nfc, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Tap YubiKey to Discover Applets")
                            }
                            if (!nfcHint.isNullOrBlank()) {
                                Spacer(Modifier.height(8.dp))
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(VoidColors.CyanHorizon.copy(alpha = 0.14f))
                                        .border(1.dp, VoidColors.CyanHorizon.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Icon(Icons.Outlined.Nfc, contentDescription = null, tint = VoidColors.CyanHorizon, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        text = nfcHint,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = VoidColors.ObsidianTextPrimary,
                                    )
                                }
                            }
                        }
                        if (yubiKeyDiscovery != null) {
                            val decFp = yubiKeyDiscovery.openPgp?.decFingerprintHex
                            Spacer(Modifier.height(10.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                val hasPqPiv = yubiKeyDiscovery.pivSlots.any { it.mlkem768PubKeyHex != null }
                                StatusPill(
                                    if (hasPqPiv) {
                                        "PIV: ${yubiKeyDiscovery.pivSlots.size} slot(s) · PQ"
                                    } else {
                                        "PIV: ${yubiKeyDiscovery.pivSlots.size} slot(s)"
                                    },
                                    VoidColors.VioletSoft,
                                    VoidColors.VioletCore.copy(alpha = 0.16f),
                                )
                                StatusPill(
                                    if (yubiKeyDiscovery.fido2HmacSecretSupported) "FIDO2 hmac" else "No FIDO2",
                                    VoidColors.CyanHorizon,
                                    VoidColors.CyanHorizon.copy(alpha = 0.14f),
                                )
                                StatusPill(
                                    when {
                                        decFp != null -> "OpenPGP · ${decFp.takeLast(8)}"
                                        yubiKeyDiscovery.openPgp != null -> "OpenPGP"
                                        else -> "No PGP"
                                    },
                                    VoidColors.TealCaustic,
                                    VoidColors.TealCaustic.copy(alpha = 0.14f),
                                )
                            }
                            if (yubiKeyDiscovery.diagnostics.isNotEmpty()) {
                                Spacer(Modifier.height(6.dp))
                                yubiKeyDiscovery.diagnostics.forEach { diag ->
                                    Text(
                                        text = diag,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = tokens.textFaint,
                                        fontSize = 10.sp,
                                    )
                                }
                            }
                        }
                        Spacer(Modifier.height(10.dp))
                        OutlinedTextField(
                            value = manualRecipientOrGpgId,
                            onValueChange = { manualRecipientOrGpgId = it },
                            label = {
                                Text(
                                    if (selectedKind == VaultKindUi.GOPASS_GPG) {
                                        "GPG Key ID (optional if discovered)"
                                    } else {
                                        "age recipient (optional if discovered)"
                                    },
                                )
                            },
                            placeholder = {
                                Text(
                                    if (selectedKind == VaultKindUi.GOPASS_GPG) "0xABCD1234..." else "age1yubikey1...",
                                )
                            },
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            colors = fieldColors(),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                if (selectedKind == VaultKindUi.GOPASS_GPG) {
                    val expectedFp = yubiKeyDiscovery?.openPgp?.decFingerprintHex
                        ?: manualRecipientOrGpgId.trim().takeIf { it.isNotBlank() }
                    val cardUrl = yubiKeyDiscovery?.openPgp?.publicKeyUrl
                    val effectiveGitHubUser = githubKeyUser.trim().ifBlank { inferredGitHubOwner.orEmpty() }
                    Spacer(Modifier.height(14.dp))
                    WizardSectionCard(title = "Public GPG Key") {
                        Text(
                            "OpenPGP smartcards store only private keys, so Void needs your public key to encrypt and match subkeys (no OpenKeychain required). Repos with .public-keys/ are also auto-detected on clone.",
                            style = MaterialTheme.typography.bodySmall,
                            color = tokens.textSoft,
                        )
                        Spacer(Modifier.height(10.dp))

                        if (importedGpgKey != null) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(Color(0xFF08070D).copy(alpha = 0.7f))
                                    .border(1.dp, VoidColors.TealCaustic.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
                                    .padding(12.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = importedGpgKey.userId
                                                ?: importedGpgKey.primaryFingerprintHex.takeLast(16),
                                            style = MaterialTheme.typography.labelLarge,
                                            color = VoidColors.ObsidianTextPrimary,
                                        )
                                        Text(
                                            text = "${importedGpgKey.sourceLabel} · ${importedGpgKey.primaryFingerprintHex.takeLast(8)}",
                                            fontFamily = VoidFonts.Mono,
                                            fontSize = 10.sp,
                                            color = tokens.textFaint,
                                        )
                                    }
                                    OutlinedButton(
                                        onClick = onClearGpgPublicKey,
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        Text("Clear", fontSize = 11.sp)
                                    }
                                }
                                if (importedGpgKey.matchesCardDecKey != null) {
                                    Spacer(Modifier.height(6.dp))
                                    StatusPill(
                                        if (importedGpgKey.matchesCardDecKey) "Matches YubiKey" else "Fingerprint mismatch",
                                        if (importedGpgKey.matchesCardDecKey) VoidColors.SuccessTeal else VoidColors.AlertRose,
                                        if (importedGpgKey.matchesCardDecKey) {
                                            VoidColors.SuccessTeal.copy(alpha = 0.14f)
                                        } else {
                                            VoidColors.AlertRose.copy(alpha = 0.14f)
                                        },
                                    )
                                }
                            }
                            Spacer(Modifier.height(10.dp))
                        }

                        if (inferredGitHubOwner.isNullOrBlank()) {
                            OutlinedTextField(
                                value = githubKeyUser,
                                onValueChange = { githubKeyUser = it },
                                label = { Text("GitHub username (optional)") },
                                placeholder = { Text("octocat") },
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                colors = fieldColors(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Spacer(Modifier.height(8.dp))
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = { onFetchGpgFromGitHub(effectiveGitHubUser, expectedFp) },
                                enabled = !gpgImportBusy && effectiveGitHubUser.isNotBlank(),
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Text("Fetch GitHub", fontSize = 12.sp)
                            }
                            OutlinedButton(
                                onClick = { onFetchGpgFromKeyserver(expectedFp.orEmpty()) },
                                enabled = !gpgImportBusy && !expectedFp.isNullOrBlank(),
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Text("keys.openpgp.org", fontSize = 12.sp)
                            }
                        }

                        if (!cardUrl.isNullOrBlank()) {
                            Spacer(Modifier.height(8.dp))
                            OutlinedButton(
                                onClick = { onFetchGpgFromCardUrl(cardUrl, expectedFp) },
                                enabled = !gpgImportBusy,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Outlined.CloudDownload, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Fetch from Card URL", fontSize = 12.sp)
                            }
                        }

                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = { onPickGpgKeyFile(expectedFp) },
                                enabled = !gpgImportBusy,
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Outlined.UploadFile, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Import .asc/.gpg", fontSize = 12.sp)
                            }
                            OutlinedButton(
                                onClick = { showPasteGpgKey = !showPasteGpgKey },
                                enabled = !gpgImportBusy,
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Text(if (showPasteGpgKey) "Hide Paste" else "Paste Key", fontSize = 12.sp)
                            }
                        }

                        if (showPasteGpgKey) {
                            Spacer(Modifier.height(10.dp))
                            OutlinedTextField(
                                value = pastedGpgKeyText,
                                onValueChange = { pastedGpgKeyText = it },
                                label = { Text("Armored public key block") },
                                placeholder = { Text("-----BEGIN PGP PUBLIC KEY BLOCK-----") },
                                minLines = 4,
                                maxLines = 6,
                                shape = RoundedCornerShape(14.dp),
                                colors = fieldColors(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Spacer(Modifier.height(8.dp))
                            Button(
                                onClick = {
                                    onPasteGpgPublicKey(pastedGpgKeyText, expectedFp)
                                    showPasteGpgKey = false
                                    pastedGpgKeyText = ""
                                },
                                enabled = !gpgImportBusy && pastedGpgKeyText.isNotBlank(),
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = VoidColors.VioletCore,
                                    contentColor = Color.White,
                                ),
                            ) {
                                Text("Verify & Import", fontSize = 12.sp)
                            }
                        }

                        if (gpgImportBusy) {
                            Spacer(Modifier.height(8.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                CircularProgressIndicator(
                                    color = VoidColors.VioletSoft,
                                    strokeWidth = 2.dp,
                                    modifier = Modifier.size(14.dp),
                                )
                                Spacer(Modifier.width(8.dp))
                                Text("Fetching & verifying public GPG key…", style = MaterialTheme.typography.labelSmall, color = tokens.textSoft)
                            }
                        } else if (!gpgImportMessage.isNullOrBlank()) {
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = gpgImportMessage,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (importedGpgKey != null && importedGpgKey.matchesCardDecKey != false) {
                                    VoidColors.TealCaustic
                                } else {
                                    VoidColors.CyanHorizon
                                },
                            )
                        }
                    }
                }
            }

            else -> {
                // Step 3: Review & Finish
                WizardSectionCard(title = "Review Configuration") {
                    SummaryRow("Mode", if (isExistingRepo) "Clone Existing Repo" else "Create New Vault")
                    SummaryRow("Vault Name", vaultAlias.trim().ifBlank { "Personal" })
                    SummaryRow("Remote", remoteUrl.trim().ifBlank { "Local only (add remote later)" })
                    SummaryRow("Format", if (isExistingRepo) "${selectedKind.label} (auto-detect)" else selectedKind.label)
                    SummaryRow(
                        "Key Mode",
                        when {
                            useYubiKey && yubiKeyDiscovery != null -> "YubiKey (${yubiKeyDiscovery.transportLabel} discovered)"
                            useYubiKey -> "YubiKey (NFC / USB-C)"
                            selectedKind == VaultKindUi.GOPASS_GPG -> "OpenPGP Key ID"
                            isExistingRepo && importedAgeIdentity.isNotBlank() -> "Imported age key (sealed)"
                            else -> "New on-device age1pq1 key (sealed)"
                        },
                    )
                    if (selectedKind == VaultKindUi.GOPASS_GPG) {
                        SummaryRow(
                            "GPG Public Key",
                            importedGpgKey?.let {
                                it.userId ?: it.primaryFingerprintHex.takeLast(12)
                            } ?: if (isExistingRepo) "Auto-detect .public-keys/ or import later" else "Not imported yet",
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.Fingerprint, contentDescription = null, tint = VoidColors.SuccessTeal, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(biometricSummary, style = MaterialTheme.typography.labelSmall, color = tokens.textSoft)
                    }
                }
            }
        }

        if (!errorMessage.isNullOrBlank()) {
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
                Text(errorMessage, style = MaterialTheme.typography.bodySmall, color = VoidColors.ObsidianTextPrimary)
            }
        }

        Spacer(Modifier.height(20.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (step > 0) {
                OutlinedButton(
                    onClick = { step -= 1 },
                    enabled = !isBusy,
                    modifier = Modifier.weight(1f).height(50.dp),
                    shape = RoundedCornerShape(16.dp),
                ) {
                    Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Back")
                }
            }

            if (step < 2) {
                Button(
                    onClick = { step += 1 },
                    enabled = step != 0 || canAdvanceFromStep1,
                    modifier = Modifier.weight(1f).height(50.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = VoidColors.VioletCore,
                        contentColor = Color.White,
                    ),
                ) {
                    Text("Continue")
                    Spacer(Modifier.width(6.dp))
                    Icon(Icons.AutoMirrored.Outlined.ArrowForward, contentDescription = null, modifier = Modifier.size(18.dp))
                }
            } else {
                Button(
                    onClick = {
                        onSubmit(
                            OnboardingSubmission(
                                isExistingRepo = isExistingRepo,
                                alias = vaultAlias.trim().ifBlank { "Personal" },
                                remoteUrl = remoteUrl.trim(),
                                httpsToken = httpsToken.trim(),
                                kind = selectedKind,
                                useYubiKey = useYubiKey,
                                importedAgeIdentity = importedAgeIdentity.trim(),
                                manualRecipientOrGpgId = manualRecipientOrGpgId.trim(),
                                importedGpgPublicKeyArmored = importedGpgKey?.armoredBundle.orEmpty(),
                            ),
                        )
                    },
                    enabled = !isBusy,
                    modifier = Modifier.weight(1f).height(50.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = VoidColors.VioletCore,
                        contentColor = Color.White,
                    ),
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            color = Color.White,
                            strokeWidth = 2.dp,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(if (isExistingRepo) "Cloning…" else "Creating…")
                    } else {
                        Icon(Icons.Outlined.CheckCircle, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(if (isExistingRepo) "Clone & Open Vault" else "Create Vault")
                    }
                }
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun WizardSectionCard(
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
        Text(
            title.uppercase(),
            style = MaterialTheme.typography.labelSmall,
            color = tokens.textFaint,
            letterSpacing = 0.8.sp,
        )
        Spacer(Modifier.height(10.dp))
        content()
    }
}

@Composable
private fun ChoiceCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(18.dp))
            .background(if (selected) VoidColors.VioletCore.copy(alpha = 0.22f) else tokens.glassBg)
            .border(
                1.dp,
                if (selected) VoidColors.VioletSoft.copy(alpha = 0.7f) else tokens.borderHair,
                RoundedCornerShape(18.dp),
            )
            .clickable(onClick = onClick)
            .padding(14.dp),
    ) {
        Icon(
            icon,
            contentDescription = null,
            tint = if (selected) VoidColors.VioletSoft else tokens.textSoft,
            modifier = Modifier.size(22.dp),
        )
        Spacer(Modifier.height(8.dp))
        Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
        Text(subtitle, style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
    }
}

@Composable
private fun FormatRow(
    title: String,
    badge: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(if (selected) VoidColors.VioletCore.copy(alpha = 0.20f) else Color(0xFF08070D).copy(alpha = 0.55f))
            .border(
                1.dp,
                if (selected) VoidColors.VioletSoft.copy(alpha = 0.65f) else tokens.borderHair,
                RoundedCornerShape(14.dp),
            )
            .clickable(onClick = onClick)
            .padding(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurface)
            StatusPill(
                badge,
                if (selected) VoidColors.CyanIce else tokens.textFaint,
                if (selected) VoidColors.CyanHorizon.copy(alpha = 0.16f) else tokens.borderHair.copy(alpha = 0.3f),
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(subtitle, style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
    }
}

@Composable
private fun TogglePill(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(if (selected) VoidColors.ObsidianTextPrimary else Color.Transparent)
            .border(
                1.dp,
                if (selected) VoidColors.ObsidianTextPrimary else tokens.borderHair,
                RoundedCornerShape(999.dp),
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 7.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = if (selected) Color(0xFF0B0A10) else tokens.textSoft,
        )
    }
}

@Composable
private fun SummaryRow(label: String, value: String) {
    val tokens = LocalVoidTokens.current
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = tokens.textFaint)
        Text(
            value,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun fieldColors() = OutlinedTextFieldDefaults.colors(
    focusedContainerColor = Color(0xFF08070D).copy(alpha = 0.65f),
    unfocusedContainerColor = Color(0xFF08070D).copy(alpha = 0.45f),
    focusedBorderColor = VoidColors.VioletSoft.copy(alpha = 0.65f),
    unfocusedBorderColor = LocalVoidTokens.current.borderHair,
)
