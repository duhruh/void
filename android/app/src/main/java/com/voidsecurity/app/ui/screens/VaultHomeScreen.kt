package com.voidsecurity.app.ui.screens

import android.view.HapticFeedbackConstants
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.AutoAwesome
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.CloudDone
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Nfc
import androidx.compose.material.icons.outlined.Password
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.pulltorefresh.PullToRefreshDefaults
import androidx.compose.material3.pulltorefresh.rememberPullToRefreshState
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
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.voidsecurity.app.data.MountedVaultUi
import com.voidsecurity.app.data.StatusBannerState
import com.voidsecurity.app.data.StatusBannerTone
import com.voidsecurity.app.data.VaultEntryUi
import com.voidsecurity.app.ui.components.StatusPill
import com.voidsecurity.app.ui.components.VoidAnimatedLogo
import com.voidsecurity.app.ui.components.VoidSingularityVariant
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts
import uniffi.void_core.parseQuickCommand

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultHomeScreen(
    vaults: List<MountedVaultUi>,
    selectedVaultId: String?,
    entries: List<VaultEntryUi>,
    searchQuery: String,
    clipboardRemainingSec: Int,
    onSearchChange: (String) -> Unit,
    onSelectVault: (String?) -> Unit,
    onOpenEntry: (VaultEntryUi) -> Unit,
    onInstantCreate: (domain: String, username: String, path: String) -> Unit,
    onOpenQuickCreate: (domain: String, username: String) -> Unit,
    onOpenPwgen: () -> Unit,
    onOpenVoidDrop: () -> Unit,
    onOpenSettings: () -> Unit,
    onSyncAll: () -> Unit,
    onAddVault: () -> Unit = {},
    isSyncing: Boolean = false,
    statusBanner: StatusBannerState? = null,
    onDismissBanner: () -> Unit = {},
    onBannerClick: (() -> Unit)? = null,
    recentlyAddedEntryIds: Set<String> = emptySet(),
    lockedVaults: List<MountedVaultUi> = emptyList(),
    onUnlockVault: (String) -> Unit = {},
) {
    val tokens = LocalVoidTokens.current
    val view = LocalView.current
    val pullToRefreshState = rememberPullToRefreshState()
    var wasPastThreshold by remember { mutableStateOf(false) }

    LaunchedEffect(pullToRefreshState.distanceFraction, isSyncing) {
        val past = !isSyncing && pullToRefreshState.distanceFraction >= 1f
        if (past && !wasPastThreshold) {
            view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
        }
        wasPastThreshold = past
    }

    val syncRotation = if (isSyncing) {
        val syncTransition = rememberInfiniteTransition(label = "vault-sync-spin")
        val angle by syncTransition.animateFloat(
            initialValue = 0f,
            targetValue = -360f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 950, easing = LinearEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "vault-sync-angle",
        )
        angle
    } else {
        0f
    }
    val slashCmd = if (searchQuery.trim().startsWith("/")) {
        runCatching { parseQuickCommand(searchQuery) }.getOrNull()
    } else {
        null
    }

    val filtered = entries.filter { entry ->
        val vaultMatch = selectedVaultId == null || entry.vaultId == selectedVaultId
        val q = searchQuery.trim().lowercase()
        val queryMatch = q.isEmpty() || q.startsWith("/") ||
            entry.path.lowercase().contains(q) ||
            entry.title.lowercase().contains(q) ||
            (entry.username?.lowercase()?.contains(q) == true) ||
            entry.tags.any { it.lowercase().contains(q) }
        vaultMatch && queryMatch
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        floatingActionButton = {
            FloatingActionButton(
                onClick = { onOpenQuickCreate("", "") },
                containerColor = VoidColors.VioletCore,
                contentColor = Color.White,
                shape = RoundedCornerShape(18.dp),
            ) {
                Icon(Icons.Outlined.Add, contentDescription = "Quick Create")
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp),
        ) {
            Spacer(Modifier.height(12.dp))
            // Obsidian Singularity top bar
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    VoidAnimatedLogo(
                        size = 34.dp,
                        variant = if (isSyncing) {
                            VoidSingularityVariant.GRAVITATIONAL_PULL
                        } else {
                            VoidSingularityVariant.AURORA_TIDE
                        },
                    )
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text("Void", style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onBackground)
                        Text(
                            "Post-quantum vault · ${entries.size} entries",
                            style = MaterialTheme.typography.labelSmall,
                            color = tokens.textFaint,
                        )
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = onSyncAll,
                        enabled = !isSyncing,
                    ) {
                        Icon(
                            Icons.Outlined.Sync,
                            contentDescription = if (isSyncing) "Syncing" else "Sync",
                            tint = VoidColors.CyanHorizon,
                            modifier = Modifier.graphicsLayer { rotationZ = syncRotation },
                        )
                    }
                    IconButton(onClick = onOpenPwgen) {
                        Icon(Icons.Outlined.Password, contentDescription = "Password Generator", tint = VoidColors.VioletSoft)
                    }
                    IconButton(onClick = onOpenVoidDrop) {
                        Icon(Icons.Outlined.QrCode2, contentDescription = "Void Drop", tint = VoidColors.TealCaustic)
                    }
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Outlined.Settings, contentDescription = "Settings", tint = tokens.textSoft)
                    }
                }
            }

            if (clipboardRemainingSec > 0) {
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(VoidColors.CyanHorizon.copy(alpha = 0.12f))
                        .border(1.dp, VoidColors.CyanHorizon.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        "Concealed secret in clipboard",
                        style = MaterialTheme.typography.labelMedium,
                        color = VoidColors.CyanIce,
                    )
                    Text(
                        "Purges in ${clipboardRemainingSec}s",
                        style = MaterialTheme.typography.labelSmall,
                        color = VoidColors.CyanHorizon,
                    )
                }
            }

            Spacer(Modifier.height(14.dp))
            // Quick Access Search Bar with `/new domain user` instant command
            OutlinedTextField(
                value = searchQuery,
                onValueChange = onSearchChange,
                placeholder = {
                    Text(
                        "Search vault or type /new domain user",
                        style = MaterialTheme.typography.bodyMedium,
                        color = tokens.textFaint,
                    )
                },
                leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null, tint = VoidColors.VioletSoft) },
                singleLine = true,
                shape = RoundedCornerShape(18.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = tokens.glassBg,
                    unfocusedContainerColor = tokens.glassBg,
                    focusedBorderColor = VoidColors.VioletSoft.copy(alpha = 0.55f),
                    unfocusedBorderColor = tokens.borderHair,
                ),
                modifier = Modifier.fillMaxWidth(),
            )

            // Instant Create / Quick Create slash command card
            if (slashCmd != null) {
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(VoidColors.VioletCore.copy(alpha = 0.18f))
                        .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.45f), RoundedCornerShape(16.dp))
                        .clickable {
                            if (slashCmd.kind == "instant-create") {
                                onInstantCreate(slashCmd.domain, slashCmd.username, slashCmd.path)
                            } else {
                                onOpenQuickCreate(slashCmd.domain, slashCmd.username)
                            }
                        }
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Outlined.AutoAwesome, contentDescription = null, tint = VoidColors.VioletSoft)
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text(slashCmd.label, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onBackground)
                        Text(slashCmd.description, style = MaterialTheme.typography.labelSmall, color = VoidColors.CyanHorizon)
                    }
                }
            }

            AnimatedVisibility(
                visible = statusBanner != null,
                enter = expandVertically() + fadeIn(),
                exit = shrinkVertically() + fadeOut(),
            ) {
                statusBanner?.let { banner ->
                    Column {
                        Spacer(Modifier.height(10.dp))
                        SyncStatusBanner(
                            banner = banner,
                            onDismiss = onDismissBanner,
                            onClick = onBannerClick,
                        )
                    }
                }
            }

            Spacer(Modifier.height(12.dp))
            // Multi-vault switcher chips
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                VaultChip(
                    label = "All Vaults (${entries.size})",
                    selected = selectedVaultId == null,
                    isPq = true,
                    onClick = { onSelectVault(null) },
                )
                vaults.forEach { vault ->
                    VaultChip(
                        label = "${vault.alias} · ${vault.kind.badge}",
                        selected = selectedVaultId == vault.id,
                        isPq = vault.isPostQuantum,
                        onClick = { onSelectVault(vault.id) },
                    )
                }
                VaultChip(
                    label = "+ Vault",
                    selected = false,
                    isPq = false,
                    onClick = onAddVault,
                )
            }

            Spacer(Modifier.height(14.dp))
            // Entries list or clean empty state with pull-to-refresh
            PullToRefreshBox(
                isRefreshing = isSyncing,
                onRefresh = onSyncAll,
                state = pullToRefreshState,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                indicator = {
                    PullToRefreshDefaults.Indicator(
                        state = pullToRefreshState,
                        isRefreshing = isSyncing,
                        modifier = Modifier.align(Alignment.TopCenter),
                        containerColor = MaterialTheme.colorScheme.surfaceVariant,
                        color = VoidColors.CyanHorizon,
                    )
                },
            ) {
                val visibleLockedVaults = remember(lockedVaults, selectedVaultId) {
                    if (selectedVaultId == null) {
                        lockedVaults
                    } else {
                        lockedVaults.filter { it.id == selectedVaultId }
                    }
                }
                val primaryLockedVault = if (searchQuery.isBlank()) {
                    visibleLockedVaults.firstOrNull()
                } else {
                    null
                }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    contentPadding = PaddingValues(top = 4.dp, bottom = 96.dp),
                ) {
                    if (filtered.isEmpty() && primaryLockedVault != null) {
                        item(key = "locked-vault-${primaryLockedVault.id}") {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(22.dp))
                                    .background(tokens.glassBg)
                                    .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.45f), RoundedCornerShape(22.dp))
                                    .padding(24.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                VoidAnimatedLogo(
                                    size = 54.dp,
                                    variant = if (isSyncing) {
                                        VoidSingularityVariant.GRAVITATIONAL_PULL
                                    } else {
                                        VoidSingularityVariant.SINGULARITY_PULSE
                                    },
                                )
                                Spacer(Modifier.height(12.dp))
                                Text(
                                    text = "Unlock ${primaryLockedVault.alias}",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "This vault's encrypted index (index.age) requires your YubiKey to decrypt in RAM.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = tokens.textSoft,
                                )
                                Spacer(Modifier.height(16.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Button(
                                        onClick = { onUnlockVault(primaryLockedVault.id) },
                                        shape = RoundedCornerShape(14.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = VoidColors.VioletCore,
                                            contentColor = Color.White,
                                        ),
                                    ) {
                                        Icon(
                                            Icons.Outlined.Nfc,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Text("Unlock with YubiKey")
                                    }
                                    OutlinedButton(
                                        onClick = onSyncAll,
                                        enabled = !isSyncing,
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        if (isSyncing) {
                                            CircularProgressIndicator(
                                                modifier = Modifier.size(14.dp),
                                                strokeWidth = 2.dp,
                                                color = VoidColors.CyanHorizon,
                                            )
                                            Spacer(Modifier.width(8.dp))
                                            Text("Syncing…")
                                        } else {
                                            Text("Sync Remote")
                                        }
                                    }
                                }
                            }
                        }
                    } else if (filtered.isEmpty()) {
                        item(key = "empty-vault-state") {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(22.dp))
                                    .background(tokens.glassBg)
                                    .border(1.dp, tokens.borderHair, RoundedCornerShape(22.dp))
                                    .padding(24.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                VoidAnimatedLogo(
                                    size = 48.dp,
                                    variant = if (isSyncing) {
                                        VoidSingularityVariant.GRAVITATIONAL_PULL
                                    } else {
                                        VoidSingularityVariant.SINGULARITY_PULSE
                                    },
                                )
                                Spacer(Modifier.height(12.dp))
                                Text(
                                    text = if (searchQuery.isNotBlank()) "No matching secrets" else "No secrets yet",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = if (searchQuery.isNotBlank()) {
                                        "Try another search or use /new domain user."
                                    } else {
                                        "Pull down to sync from your Git remote, or create your first encrypted entry."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = tokens.textSoft,
                                )
                                if (searchQuery.isBlank()) {
                                    Spacer(Modifier.height(16.dp))
                                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Button(
                                            onClick = { onOpenQuickCreate("", "") },
                                            shape = RoundedCornerShape(14.dp),
                                            colors = ButtonDefaults.buttonColors(
                                                containerColor = VoidColors.VioletCore,
                                                contentColor = Color.White,
                                            ),
                                        ) {
                                            Text("Create Secret")
                                        }
                                        OutlinedButton(
                                            onClick = onSyncAll,
                                            enabled = !isSyncing,
                                            shape = RoundedCornerShape(14.dp),
                                        ) {
                                            if (isSyncing) {
                                                CircularProgressIndicator(
                                                    modifier = Modifier.size(14.dp),
                                                    strokeWidth = 2.dp,
                                                    color = VoidColors.CyanHorizon,
                                                )
                                                Spacer(Modifier.width(8.dp))
                                                Text("Syncing…")
                                            } else {
                                                Text("Sync Remote")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        if (searchQuery.isBlank() && visibleLockedVaults.isNotEmpty()) {
                            items(visibleLockedVaults, key = { "locked-banner-${it.id}" }) { locked ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(16.dp))
                                        .background(VoidColors.VioletCore.copy(alpha = 0.16f))
                                        .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.45f), RoundedCornerShape(16.dp))
                                        .clickable { onUnlockVault(locked.id) }
                                        .padding(horizontal = 14.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Icon(
                                            Icons.Outlined.Nfc,
                                            contentDescription = null,
                                            tint = VoidColors.VioletSoft,
                                            modifier = Modifier.size(18.dp),
                                        )
                                        Spacer(Modifier.width(10.dp))
                                        Column {
                                            Text(
                                                text = "Unlock ${locked.alias}",
                                                style = MaterialTheme.typography.labelLarge,
                                                color = MaterialTheme.colorScheme.onSurface,
                                            )
                                            Text(
                                                text = "Tap YubiKey to decrypt index.age",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = tokens.textSoft,
                                            )
                                        }
                                    }
                                    Text(
                                        text = "Unlock",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = VoidColors.CyanHorizon,
                                    )
                                }
                            }
                        }
                        items(filtered, key = { it.id }) { entry ->
                            VaultEntryRow(
                                entry = entry,
                                isNew = entry.id in recentlyAddedEntryIds,
                                onClick = { onOpenEntry(entry) },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SyncStatusBanner(
    banner: StatusBannerState,
    onDismiss: () -> Unit,
    onClick: (() -> Unit)? = null,
) {
    val tokens = LocalVoidTokens.current
    val accent = when (banner.tone) {
        StatusBannerTone.SYNCING -> VoidColors.CyanHorizon
        StatusBannerTone.SUCCESS -> VoidColors.SuccessTeal
        StatusBannerTone.WARNING -> VoidColors.AlertAmber
        StatusBannerTone.ERROR -> VoidColors.AlertRose
        StatusBannerTone.INFO -> VoidColors.VioletSoft
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(accent.copy(alpha = 0.14f))
            .border(1.dp, accent.copy(alpha = 0.4f), RoundedCornerShape(12.dp))
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(start = 12.dp, end = 6.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        when (banner.tone) {
            StatusBannerTone.SYNCING -> CircularProgressIndicator(
                modifier = Modifier.size(15.dp),
                strokeWidth = 2.dp,
                color = accent,
            )
            StatusBannerTone.SUCCESS -> Icon(
                imageVector = Icons.Outlined.CloudDone,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(17.dp),
            )
            StatusBannerTone.WARNING -> Icon(
                imageVector = Icons.Outlined.WarningAmber,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(17.dp),
            )
            StatusBannerTone.ERROR -> Icon(
                imageVector = Icons.Outlined.ErrorOutline,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(17.dp),
            )
            StatusBannerTone.INFO -> Icon(
                imageVector = Icons.Outlined.Sync,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(17.dp),
            )
        }
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = banner.message,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            if (!banner.detail.isNullOrBlank()) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = banner.detail,
                    style = MaterialTheme.typography.labelSmall,
                    color = tokens.textSoft,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (banner.tone != StatusBannerTone.SYNCING) {
            IconButton(
                onClick = onDismiss,
                modifier = Modifier.size(28.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Close,
                    contentDescription = "Dismiss",
                    tint = tokens.textSoft,
                    modifier = Modifier.size(15.dp),
                )
            }
        }
    }
}

@Composable
private fun VaultChip(
    label: String,
    selected: Boolean,
    isPq: Boolean,
    onClick: () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    val bg = if (selected) VoidColors.VioletCore.copy(alpha = 0.24f) else tokens.glassBg
    val border = if (selected) VoidColors.VioletSoft.copy(alpha = 0.65f) else tokens.borderHair
    val fg = if (selected) VoidColors.ObsidianTextPrimary else tokens.textSoft

    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(50))
            .clickable(onClick = onClick)
            .padding(horizontal = 13.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (isPq) {
            Icon(Icons.Outlined.Shield, contentDescription = null, tint = VoidColors.TealCaustic, modifier = Modifier.size(13.dp))
            Spacer(Modifier.width(5.dp))
        }
        Text(label, style = MaterialTheme.typography.labelSmall, color = fg)
    }
}

@Composable
private fun VaultEntryRow(
    entry: VaultEntryUi,
    isNew: Boolean = false,
    onClick: () -> Unit,
) {
    val tokens = LocalVoidTokens.current
    val cardBorder = if (isNew) VoidColors.CyanHorizon.copy(alpha = 0.6f) else tokens.borderHair
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(tokens.glassBg)
            .border(1.dp, cardBorder, RoundedCornerShape(18.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 15.dp, vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(VoidColors.VioletCore.copy(alpha = 0.16f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = if (entry.entryType == "pin") Icons.Outlined.Key else Icons.Outlined.Folder,
                contentDescription = null,
                tint = VoidColors.VioletSoft,
                modifier = Modifier.size(20.dp),
            )
        }
        Spacer(Modifier.width(13.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(entry.title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                if (isNew) {
                    StatusPill("NEW", VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.16f))
                }
                if (entry.hasTotp) {
                    StatusPill("2FA", VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.14f))
                }
            }
            Spacer(Modifier.height(2.dp))
            Text(
                text = entry.username ?: entry.path,
                style = MaterialTheme.typography.bodyMedium,
                color = tokens.textSoft,
            )
            Text(
                text = entry.path,
                fontFamily = VoidFonts.Mono,
                fontSize = 10.5.sp,
                color = tokens.textFaint,
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            StatusPill(
                text = entry.requiredApplet.badgeText,
                color = VoidColors.VioletSoft,
                background = VoidColors.VioletCore.copy(alpha = 0.14f),
            )
            Icon(
                imageVector = Icons.Outlined.Nfc,
                contentDescription = "Requires YubiKey tap",
                tint = tokens.textFaint,
                modifier = Modifier.size(16.dp),
            )
        }
    }
}
