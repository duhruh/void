package com.voidsecurity.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material.icons.outlined.Autorenew
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts
import uniffi.void_core.buildQuickCreate
import uniffi.void_core.pwgenPassphrase
import uniffi.void_core.pwgenPassword
import uniffi.void_core.pwgenPin

@Composable
fun QuickCreateSheetContent(
    initialDomain: String = "",
    initialUsername: String = "",
    existingPaths: Set<String> = emptySet(),
    isSaving: Boolean = false,
    errorMessage: String? = null,
    onSave: (path: String, password: String, metadata: Map<String, String>) -> Unit,
    onDismiss: () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    var mode by remember { mutableStateOf("website") }
    var domain by remember { mutableStateOf(initialDomain) }
    var username by remember { mutableStateOf(initialUsername) }
    var useSymbols by remember { mutableStateOf(false) }
    var usePassphrase by remember { mutableStateOf(false) }
    var password by remember {
        mutableStateOf(
            runCatching { pwgenPassword(24u, true, true, true, false, false) }.getOrDefault(""),
        )
    }

    val built = remember(mode, domain, username) {
        runCatching { buildQuickCreate(mode, null, domain, username, null) }.getOrNull()
    }
    val previewPath = built?.path.orEmpty()
    val isDuplicate = previewPath.isNotEmpty() && existingPaths.contains(previewPath)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp))
            .background(Color(0xFF100E18))
            .border(1.dp, tokens.borderStrong, RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp))
            .padding(22.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text("Quick Create", style = MaterialTheme.typography.headlineMedium, color = VoidColors.ObsidianTextPrimary)
            IconButton(onClick = onDismiss, enabled = !isSaving) {
                Icon(Icons.Outlined.Close, contentDescription = "Close", tint = tokens.textSoft)
            }
        }
        Text(
            "Zero YubiKey tap required — encrypts locally to public recipients & queues sync",
            style = MaterialTheme.typography.labelSmall,
            color = tokens.textFaint,
        )
        Spacer(Modifier.height(14.dp))

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("website" to "Website", "pin" to "PIN", "generic" to "Generic").forEach { (id, label) ->
                FilterChip(
                    selected = mode == id,
                    enabled = !isSaving,
                    onClick = {
                        mode = id
                        password = when (id) {
                            "pin" -> runCatching { pwgenPin(6u) }.getOrDefault("123456")
                            else -> runCatching { pwgenPassword(24u, true, true, true, useSymbols, false) }.getOrDefault("")
                        }
                    },
                    label = { Text(label) },
                )
            }
        }
        Spacer(Modifier.height(12.dp))

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedTextField(
                value = domain,
                onValueChange = { domain = it },
                enabled = !isSaving,
                label = { Text(if (mode == "pin") "Authority" else if (mode == "generic") "Path" else "Domain") },
                singleLine = true,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(14.dp),
            )
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                enabled = !isSaving,
                label = { Text(if (mode == "pin") "Label" else "Username") },
                singleLine = true,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(14.dp),
            )
        }

        if (previewPath.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = if (isDuplicate) "⚠ Already exists: $previewPath" else "Path: $previewPath",
                fontFamily = VoidFonts.Mono,
                fontSize = 11.5.sp,
                color = if (isDuplicate) VoidColors.AlertAmber else VoidColors.CyanHorizon,
            )
        }

        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(tokens.glassBg)
                .border(1.dp, tokens.borderHair, RoundedCornerShape(14.dp))
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = password,
                fontFamily = VoidFonts.Mono,
                fontSize = 13.sp,
                color = VoidColors.ObsidianTextPrimary,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                enabled = !isSaving,
                onClick = {
                    password = when {
                        mode == "pin" -> runCatching { pwgenPin(6u) }.getOrDefault("")
                        usePassphrase -> runCatching { pwgenPassphrase(4u, "-", true, true) }.getOrDefault("")
                        else -> runCatching { pwgenPassword(24u, true, true, true, useSymbols, false) }.getOrDefault("")
                    }
                },
            ) {
                Icon(Icons.Outlined.Autorenew, contentDescription = "Regenerate", tint = VoidColors.VioletSoft)
            }
        }

        if (mode != "pin") {
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = useSymbols,
                    enabled = !isSaving,
                    onClick = {
                        useSymbols = !useSymbols
                        usePassphrase = false
                        password = runCatching { pwgenPassword(24u, true, true, true, useSymbols, false) }.getOrDefault("")
                    },
                    label = { Text("Symbols") },
                )
                FilterChip(
                    selected = usePassphrase,
                    enabled = !isSaving,
                    onClick = {
                        usePassphrase = !usePassphrase
                        password = if (usePassphrase) {
                            runCatching { pwgenPassphrase(4u, "-", true, true) }.getOrDefault("")
                        } else {
                            runCatching { pwgenPassword(24u, true, true, true, useSymbols, false) }.getOrDefault("")
                        }
                    },
                    label = { Text("Passphrase") },
                )
            }
        }

        if (!errorMessage.isNullOrBlank()) {
            Spacer(Modifier.height(12.dp))
            Text(
                text = errorMessage,
                style = MaterialTheme.typography.labelSmall,
                color = VoidColors.AlertRose,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(VoidColors.AlertRose.copy(alpha = 0.14f))
                    .border(1.dp, VoidColors.AlertRose.copy(alpha = 0.4f), RoundedCornerShape(12.dp))
                    .padding(horizontal = 12.dp, vertical = 8.dp),
            )
        }

        Spacer(Modifier.height(16.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedButton(
                onClick = onDismiss,
                enabled = !isSaving,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(14.dp),
            ) {
                Text("Cancel")
            }
            Button(
                onClick = {
                    if (previewPath.isNotEmpty() && password.isNotEmpty()) {
                        onSave(previewPath, password, built?.metadata ?: emptyMap())
                    }
                },
                enabled = !isSaving && previewPath.isNotEmpty() && password.isNotEmpty(),
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = VoidColors.VioletCore, contentColor = Color.White),
            ) {
                if (isSaving) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = Color.White,
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Saving & syncing…")
                } else {
                    Text("Save & Sync")
                }
            }
        }
    }
}

@Composable
fun PwgenSheetContent(
    onCopy: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    var mode by remember { mutableStateOf("password") }
    var length by remember { mutableFloatStateOf(24f) }
    var symbols by remember { mutableStateOf(false) }
    var avoidAmbiguous by remember { mutableStateOf(true) }
    var value by remember {
        mutableStateOf(runCatching { pwgenPassword(24u, true, true, true, false, true) }.getOrDefault(""))
    }

    fun roll() {
        value = when (mode) {
            "passphrase" -> runCatching { pwgenPassphrase(5u, "-", true, true) }.getOrDefault("")
            "pin" -> runCatching { pwgenPin(length.toInt().coerceIn(4, 12).toUInt()) }.getOrDefault("")
            else -> runCatching { pwgenPassword(length.toInt().toUInt(), true, true, true, symbols, avoidAmbiguous) }.getOrDefault("")
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp))
            .background(Color(0xFF100E18))
            .border(1.dp, tokens.borderStrong, RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp))
            .padding(22.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text("Password Generator", style = MaterialTheme.typography.headlineMedium, color = VoidColors.ObsidianTextPrimary)
            IconButton(onClick = onDismiss) {
                Icon(Icons.Outlined.Close, contentDescription = "Close", tint = tokens.textSoft)
            }
        }
        Text("CSPRNG via void-core (OsRng)", style = MaterialTheme.typography.labelSmall, color = VoidColors.TealCaustic)
        Spacer(Modifier.height(14.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(tokens.glassBg)
                .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.35f), RoundedCornerShape(16.dp))
                .clickable { onCopy(value) }
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(value, fontFamily = VoidFonts.Mono, fontSize = 15.sp, color = VoidColors.CyanIce, modifier = Modifier.weight(1f))
            IconButton(onClick = { roll() }) {
                Icon(Icons.Outlined.Autorenew, contentDescription = "Roll", tint = VoidColors.VioletSoft)
            }
            IconButton(onClick = { onCopy(value) }) {
                Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy", tint = VoidColors.CyanHorizon)
            }
        }

        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("password" to "Password", "passphrase" to "XKCD", "pin" to "PIN").forEach { (id, label) ->
                FilterChip(
                    selected = mode == id,
                    onClick = {
                        mode = id
                        length = if (id == "pin") 6f else 24f
                        roll()
                    },
                    label = { Text(label) },
                )
            }
        }

        if (mode != "passphrase") {
            Spacer(Modifier.height(8.dp))
            Text("Length: ${length.toInt()}", style = MaterialTheme.typography.labelMedium, color = tokens.textSoft)
            Slider(
                value = length,
                onValueChange = {
                    length = it
                    roll()
                },
                valueRange = if (mode == "pin") 4f..12f else 8f..64f,
            )
        }
        if (mode == "password") {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("Include symbols", style = MaterialTheme.typography.bodyMedium, color = tokens.textSoft)
                Switch(checked = symbols, onCheckedChange = { symbols = it; roll() })
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("Avoid ambiguous characters", style = MaterialTheme.typography.bodyMedium, color = tokens.textSoft)
                Switch(checked = avoidAmbiguous, onCheckedChange = { avoidAmbiguous = it; roll() })
            }
        }

        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            OutlinedButton(
                onClick = onDismiss,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(14.dp),
            ) {
                Text("Close")
            }
            Button(
                onClick = { onCopy(value); onDismiss() },
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = VoidColors.VioletCore, contentColor = Color.White),
            ) {
                Icon(Icons.Outlined.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Copy & Close")
            }
        }
    }
}
