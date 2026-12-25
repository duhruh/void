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
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.AttachFile
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Nfc
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voidsecurity.app.data.VaultEntryUi
import com.voidsecurity.app.ui.components.SafeMarkdownText
import com.voidsecurity.app.ui.components.StatusPill
import com.voidsecurity.app.ui.components.TotpRingCard
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts

@Composable
fun SecretDetailScreen(
    entry: VaultEntryUi,
    decryptedPassword: String?,
    statusMessage: String? = null,
    errorMessage: String? = null,
    onBack: () -> Unit,
    onUnlockWithYubiKey: () -> Unit,
    onCopy: (label: String, value: String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    onOpenAttachment: () -> Unit,
    fixedTotpUnixSeconds: Long? = null,
) {
    val tokens = LocalVoidTokens.current
    var revealPassword by remember(decryptedPassword != null) { mutableStateOf(decryptedPassword != null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
            }
            Row {
                IconButton(onClick = onEdit) {
                    Icon(Icons.Outlined.Edit, contentDescription = "Edit", tint = VoidColors.VioletSoft)
                }
                IconButton(onClick = onDelete) {
                    Icon(Icons.Outlined.DeleteOutline, contentDescription = "Delete", tint = VoidColors.AlertRose)
                }
            }
        }

        Spacer(Modifier.height(6.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusPill(entry.requiredApplet.badgeText, VoidColors.VioletSoft, VoidColors.VioletCore.copy(alpha = 0.18f))
            entry.tags.forEach { tag ->
                StatusPill("#$tag", VoidColors.TealCaustic, VoidColors.TealCaustic.copy(alpha = 0.12f))
            }
        }
        Spacer(Modifier.height(10.dp))
        Text(entry.title, style = MaterialTheme.typography.headlineLarge, color = MaterialTheme.colorScheme.onBackground)
        Text(
            text = entry.path,
            style = MaterialTheme.typography.labelMedium,
            color = tokens.textFaint,
        )

        if (!errorMessage.isNullOrBlank()) {
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(VoidColors.AlertRose.copy(alpha = 0.14f))
                    .border(1.dp, VoidColors.AlertRose.copy(alpha = 0.48f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.ErrorOutline, contentDescription = null, tint = VoidColors.AlertRose, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(errorMessage, style = MaterialTheme.typography.bodySmall, color = VoidColors.ObsidianTextPrimary)
            }
        } else if (!statusMessage.isNullOrBlank()) {
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(VoidColors.SuccessTeal.copy(alpha = 0.14f))
                    .border(1.dp, VoidColors.SuccessTeal.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.CheckCircle, contentDescription = null, tint = VoidColors.SuccessTeal, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(statusMessage, style = MaterialTheme.typography.bodySmall, color = VoidColors.ObsidianTextPrimary)
            }
        }

        Spacer(Modifier.height(18.dp))
        // Password Card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(tokens.glassBg)
                .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
                .padding(16.dp),
        ) {
            Text("PASSWORD", style = MaterialTheme.typography.labelSmall, color = tokens.textFaint, letterSpacing = 0.8.sp)
            Spacer(Modifier.height(8.dp))
            if (decryptedPassword == null) {
                Button(
                    onClick = onUnlockWithYubiKey,
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = VoidColors.VioletCore, contentColor = Color.White),
                ) {
                    Icon(Icons.Outlined.Nfc, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Decrypt with YubiKey (${entry.requiredApplet.badgeText})")
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = if (revealPassword) decryptedPassword else "••••••••••••••••••••",
                        fontFamily = VoidFonts.Mono,
                        fontSize = 16.sp,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = { revealPassword = !revealPassword }) {
                        Icon(
                            if (revealPassword) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                            contentDescription = "Toggle password",
                            tint = tokens.textSoft,
                        )
                    }
                    IconButton(onClick = { onCopy("Password", decryptedPassword) }) {
                        Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy password", tint = VoidColors.VioletSoft)
                    }
                }
            }
        }

        // Live TOTP Card
        if (!entry.totpUri.isNullOrBlank()) {
            Spacer(Modifier.height(14.dp))
            TotpRingCard(
                totpUri = entry.totpUri,
                onCopyCode = { code -> onCopy("TOTP", code) },
                fixedUnixSeconds = fixedTotpUnixSeconds,
            )
        }

        // Metadata Fields
        if (entry.metadata.isNotEmpty()) {
            Spacer(Modifier.height(18.dp))
            Text("METADATA", style = MaterialTheme.typography.labelSmall, color = tokens.textFaint, letterSpacing = 0.8.sp)
            Spacer(Modifier.height(8.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp))
                    .background(tokens.glassBg)
                    .border(1.dp, tokens.borderHair, RoundedCornerShape(18.dp))
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                entry.metadata.forEach { (k, v) ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(k.uppercase(), style = MaterialTheme.typography.labelSmall, color = tokens.textFaint)
                            Text(v, fontFamily = VoidFonts.Mono, fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurface)
                        }
                        IconButton(onClick = { onCopy(k, v) }) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy $k", tint = VoidColors.VioletSoft, modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }
        }

        // Attachment viewer button (RAM-only!)
        if (!entry.attachmentName.isNullOrBlank()) {
            Spacer(Modifier.height(14.dp))
            OutlinedButton(
                onClick = onOpenAttachment,
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(14.dp),
            ) {
                Icon(Icons.Outlined.AttachFile, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("View ${entry.attachmentName} in RAM")
            }
        }

        // Safe Native Compose Markdown Notes (Zero WebView)
        if (entry.notes.isNotBlank()) {
            Spacer(Modifier.height(18.dp))
            Text("NOTES", style = MaterialTheme.typography.labelSmall, color = tokens.textFaint, letterSpacing = 0.8.sp)
            Spacer(Modifier.height(8.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp))
                    .background(tokens.glassBg)
                    .border(1.dp, tokens.borderHair, RoundedCornerShape(18.dp))
                    .padding(16.dp),
            ) {
                SafeMarkdownText(markdown = entry.notes)
            }
        }

        Spacer(Modifier.height(24.dp))
    }
}
