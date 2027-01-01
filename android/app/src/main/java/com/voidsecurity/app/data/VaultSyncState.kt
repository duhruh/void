package com.voidsecurity.app.data

enum class StatusBannerTone {
    INFO,
    SYNCING,
    SUCCESS,
    WARNING,
    ERROR,
}

data class StatusBannerState(
    val message: String,
    val detail: String? = null,
    val tone: StatusBannerTone = StatusBannerTone.INFO,
    val autoDismissMs: Long? = null,
)

data class VaultSyncSummary(
    val totalVaults: Int,
    val attemptedRemoteVaults: Int,
    val syncedVaults: Int,
    val pulledChanges: Boolean,
    val pushedChanges: Boolean,
    val upToDateVaults: Int,
    val conflictMessages: List<String> = emptyList(),
    val errorMessages: List<String> = emptyList(),
)

data class VaultRefreshDiff(
    val addedIds: Set<String>,
    val removedIds: Set<String>,
    val notices: List<String> = emptyList(),
    val lockedVaultIds: Set<String> = emptySet(),
)

object VaultSyncFormatter {

    fun computeEntryDiff(
        previousIds: Set<String>,
        currentIds: Set<String>,
    ): VaultRefreshDiff = VaultRefreshDiff(
        addedIds = currentIds - previousIds,
        removedIds = previousIds - currentIds,
    )

    fun formatSyncBanner(
        summary: VaultSyncSummary,
        addedCount: Int = 0,
        removedCount: Int = 0,
        loadNotice: String? = null,
    ): StatusBannerState {
        if (summary.totalVaults == 0) {
            return StatusBannerState(
                message = "No vaults configured.",
                tone = StatusBannerTone.INFO,
                autoDismissMs = 3500L,
            )
        }
        if (summary.errorMessages.isNotEmpty()) {
            val message = if (summary.syncedVaults > 0) {
                "Synced ${summary.syncedVaults} vault(s); ${summary.errorMessages.size} failed"
            } else {
                "Sync failed"
            }
            return StatusBannerState(
                message = message,
                detail = summary.errorMessages.first(),
                tone = StatusBannerTone.ERROR,
                autoDismissMs = null,
            )
        }
        if (summary.conflictMessages.isNotEmpty()) {
            return StatusBannerState(
                message = "Sync conflict detected",
                detail = summary.conflictMessages.first(),
                tone = StatusBannerTone.WARNING,
                autoDismissMs = null,
            )
        }
        if (summary.attemptedRemoteVaults == 0) {
            return StatusBannerState(
                message = "All local vaults are up to date.",
                detail = loadNotice,
                tone = StatusBannerTone.INFO,
                autoDismissMs = 3500L,
            )
        }

        val hasChanges = addedCount > 0 || removedCount > 0 || summary.pulledChanges || summary.pushedChanges
        if (hasChanges) {
            val message = when {
                addedCount > 0 && removedCount > 0 -> "Synced · $addedCount new, $removedCount removed"
                addedCount > 0 -> "Synced · $addedCount new ${if (addedCount == 1) "entry" else "entries"}"
                removedCount > 0 -> "Synced · $removedCount ${if (removedCount == 1) "entry" else "entries"} removed"
                summary.pulledChanges && summary.pushedChanges -> "Synced · pulled & pushed updates"
                summary.pulledChanges -> "Synced · vault updated from remote"
                else -> "Synced · pushed local changes"
            }
            return StatusBannerState(
                message = message,
                detail = loadNotice,
                tone = StatusBannerTone.SUCCESS,
                autoDismissMs = if (loadNotice != null) 6000L else 4000L,
            )
        }

        val upToDateMessage = if (summary.upToDateVaults == 1) {
            "Vault is up to date"
        } else {
            "All ${summary.upToDateVaults} vaults up to date"
        }
        return StatusBannerState(
            message = upToDateMessage,
            detail = loadNotice,
            tone = StatusBannerTone.SUCCESS,
            autoDismissMs = if (loadNotice != null) 5500L else 3000L,
        )
    }

    fun formatWriteBanner(
        notice: String?,
        fallbackMessage: String,
    ): StatusBannerState {
        val text = notice?.takeIf { it.isNotBlank() } ?: fallbackMessage
        val isWarning = text.contains("sync pending", ignoreCase = true) ||
            text.contains("conflict", ignoreCase = true)
        return StatusBannerState(
            message = text,
            tone = if (isWarning) StatusBannerTone.WARNING else StatusBannerTone.SUCCESS,
            autoDismissMs = if (isWarning) null else 4000L,
        )
    }
}
