package com.voidsecurity.app

import com.voidsecurity.app.data.StatusBannerTone
import com.voidsecurity.app.data.VaultSyncFormatter
import com.voidsecurity.app.data.VaultSyncSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultSyncStateTest {

    @Test
    fun computeEntryDiffTracksAddedAndRemovedIds() {
        val diff = VaultSyncFormatter.computeEntryDiff(
            previousIds = setOf("a", "b", "c"),
            currentIds = setOf("b", "c", "d", "e"),
        )
        assertEquals(setOf("d", "e"), diff.addedIds)
        assertEquals(setOf("a"), diff.removedIds)
        assertTrue(diff.lockedVaultIds.isEmpty())

        val lockedDiff = diff.copy(lockedVaultIds = setOf("v-12345678"))
        assertEquals(setOf("v-12345678"), lockedDiff.lockedVaultIds)
    }

    @Test
    fun formatSyncBannerReportsEmptyAndLocalOnlyVaults() {
        val noVaults = VaultSyncFormatter.formatSyncBanner(
            VaultSyncSummary(
                totalVaults = 0,
                attemptedRemoteVaults = 0,
                syncedVaults = 0,
                pulledChanges = false,
                pushedChanges = false,
                upToDateVaults = 0,
            ),
        )
        assertEquals(StatusBannerTone.INFO, noVaults.tone)
        assertEquals("No vaults configured.", noVaults.message)
        assertNotNull(noVaults.autoDismissMs)

        val localOnly = VaultSyncFormatter.formatSyncBanner(
            VaultSyncSummary(
                totalVaults = 1,
                attemptedRemoteVaults = 0,
                syncedVaults = 0,
                pulledChanges = false,
                pushedChanges = false,
                upToDateVaults = 0,
            ),
        )
        assertEquals(StatusBannerTone.INFO, localOnly.tone)
        assertEquals("All local vaults are up to date.", localOnly.message)
        assertNotNull(localOnly.autoDismissMs)
    }

    @Test
    fun formatSyncBannerReportsAddedRemovedPulledPushedAndUpToDate() {
        val baseSynced = VaultSyncSummary(
            totalVaults = 1,
            attemptedRemoteVaults = 1,
            syncedVaults = 1,
            pulledChanges = true,
            pushedChanges = false,
            upToDateVaults = 0,
        )

        val oneAdded = VaultSyncFormatter.formatSyncBanner(baseSynced, addedCount = 1)
        assertEquals(StatusBannerTone.SUCCESS, oneAdded.tone)
        assertEquals("Synced · 1 new entry", oneAdded.message)
        assertNotNull(oneAdded.autoDismissMs)

        val threeAdded = VaultSyncFormatter.formatSyncBanner(baseSynced, addedCount = 3)
        assertEquals(StatusBannerTone.SUCCESS, threeAdded.tone)
        assertEquals("Synced · 3 new entries", threeAdded.message)

        val addedAndRemoved = VaultSyncFormatter.formatSyncBanner(baseSynced, addedCount = 2, removedCount = 1)
        assertEquals(StatusBannerTone.SUCCESS, addedAndRemoved.tone)
        assertEquals("Synced · 2 new, 1 removed", addedAndRemoved.message)

        val pulledOnly = VaultSyncFormatter.formatSyncBanner(baseSynced, loadNotice = "Tap YubiKey to unlock index.")
        assertEquals(StatusBannerTone.SUCCESS, pulledOnly.tone)
        assertEquals("Synced · vault updated from remote", pulledOnly.message)
        assertEquals("Tap YubiKey to unlock index.", pulledOnly.detail)
        assertNotNull(pulledOnly.autoDismissMs)

        val pushedOnly = VaultSyncFormatter.formatSyncBanner(
            baseSynced.copy(pulledChanges = false, pushedChanges = true),
        )
        assertEquals(StatusBannerTone.SUCCESS, pushedOnly.tone)
        assertEquals("Synced · pushed local changes", pushedOnly.message)

        val pulledAndPushed = VaultSyncFormatter.formatSyncBanner(
            baseSynced.copy(pulledChanges = true, pushedChanges = true),
        )
        assertEquals(StatusBannerTone.SUCCESS, pulledAndPushed.tone)
        assertEquals("Synced · pulled & pushed updates", pulledAndPushed.message)

        val singleUpToDate = VaultSyncFormatter.formatSyncBanner(
            VaultSyncSummary(
                totalVaults = 1,
                attemptedRemoteVaults = 1,
                syncedVaults = 0,
                pulledChanges = false,
                pushedChanges = false,
                upToDateVaults = 1,
            ),
        )
        assertEquals(StatusBannerTone.SUCCESS, singleUpToDate.tone)
        assertEquals("Vault is up to date", singleUpToDate.message)

        val multiUpToDate = VaultSyncFormatter.formatSyncBanner(
            VaultSyncSummary(
                totalVaults = 3,
                attemptedRemoteVaults = 3,
                syncedVaults = 0,
                pulledChanges = false,
                pushedChanges = false,
                upToDateVaults = 3,
            ),
        )
        assertEquals(StatusBannerTone.SUCCESS, multiUpToDate.tone)
        assertEquals("All 3 vaults up to date", multiUpToDate.message)
    }

    @Test
    fun formatSyncBannerKeepsConflictsAndErrorsPersistentWithDetails() {
        val conflict = VaultSyncFormatter.formatSyncBanner(
            VaultSyncSummary(
                totalVaults = 1,
                attemptedRemoteVaults = 1,
                syncedVaults = 0,
                pulledChanges = false,
                pushedChanges = false,
                upToDateVaults = 0,
                conflictMessages = listOf("Concurrent remote changes detected."),
            ),
        )
        assertEquals(StatusBannerTone.WARNING, conflict.tone)
        assertEquals("Sync conflict detected", conflict.message)
        assertEquals("Concurrent remote changes detected.", conflict.detail)
        assertNull(conflict.autoDismissMs)

        val fullError = VaultSyncFormatter.formatSyncBanner(
            VaultSyncSummary(
                totalVaults = 1,
                attemptedRemoteVaults = 1,
                syncedVaults = 0,
                pulledChanges = false,
                pushedChanges = false,
                upToDateVaults = 0,
                errorMessages = listOf("Permission denied (publickey)"),
            ),
        )
        assertEquals(StatusBannerTone.ERROR, fullError.tone)
        assertEquals("Sync failed", fullError.message)
        assertEquals("Permission denied (publickey)", fullError.detail)
        assertNull(fullError.autoDismissMs)

        val partialError = VaultSyncFormatter.formatSyncBanner(
            VaultSyncSummary(
                totalVaults = 2,
                attemptedRemoteVaults = 2,
                syncedVaults = 1,
                pulledChanges = true,
                pushedChanges = false,
                upToDateVaults = 0,
                errorMessages = listOf("work: network timeout"),
            ),
        )
        assertEquals(StatusBannerTone.ERROR, partialError.tone)
        assertEquals("Synced 1 vault(s); 1 failed", partialError.message)
        assertEquals("work: network timeout", partialError.detail)
        assertNull(partialError.autoDismissMs)
    }

    @Test
    fun formatWriteBannerClassifiesSuccessAndPendingWarnings() {
        val synced = VaultSyncFormatter.formatWriteBanner("Saved & synced.", "Saved path.")
        assertEquals(StatusBannerTone.SUCCESS, synced.tone)
        assertEquals("Saved & synced.", synced.message)
        assertNotNull(synced.autoDismissMs)

        val pending = VaultSyncFormatter.formatWriteBanner(
            "Saved locally (sync pending: offline)",
            "Saved path.",
        )
        assertEquals(StatusBannerTone.WARNING, pending.tone)
        assertEquals("Saved locally (sync pending: offline)", pending.message)
        assertNull(pending.autoDismissMs)

        val fallback = VaultSyncFormatter.formatWriteBanner(null, "Created websites/example.com/user.")
        assertEquals(StatusBannerTone.SUCCESS, fallback.tone)
        assertTrue(fallback.message.contains("websites/example.com/user"))
    }
}
