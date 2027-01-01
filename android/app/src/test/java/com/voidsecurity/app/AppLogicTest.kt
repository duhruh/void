package com.voidsecurity.app

import com.voidsecurity.app.data.AppScreen
import com.voidsecurity.app.data.GatekeeperRequest
import com.voidsecurity.app.data.OpenPgpKeyFetcher
import com.voidsecurity.app.data.PersistedVaultConfig
import com.voidsecurity.app.data.VaultConfigStore
import com.voidsecurity.app.data.VaultKindUi
import com.voidsecurity.app.data.resolveInitialScreen
import com.voidsecurity.app.security.VolatileSecretCache
import com.voidsecurity.app.ui.components.MarkdownBlock
import com.voidsecurity.app.ui.components.parseSafeMarkdown
import com.voidsecurity.core.hardware.AppletKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLogicTest {

    @Test
    fun safeMarkdownParsesHeadingsBulletsAndParagraphsWithoutHtmlExecution() {
        val raw = """
            ## Recovery
            - **Key 1:** YubiKey 5C
            - <script>alert(1)</script>
            Plain line with `void run`
        """.trimIndent()
        val blocks = parseSafeMarkdown(raw)
        assertEquals(4, blocks.size)
        assertTrue(blocks[0] is MarkdownBlock.Heading)
        assertEquals("Recovery", (blocks[0] as MarkdownBlock.Heading).text)
        assertTrue(blocks[1] is MarkdownBlock.Bullet)
        assertEquals("<script>alert(1)</script>", (blocks[2] as MarkdownBlock.Bullet).text)
        assertTrue(blocks[3] is MarkdownBlock.Paragraph)
    }

    @Test
    fun volatileSecretCacheExpiresAndWipesImmediately() {
        val cache = VolatileSecretCache(defaultTtlMs = 30_000L)
        cache.put("entry-1", "s3cr3t!", nowMs = 1_000L)
        assertEquals("s3cr3t!", cache.get("entry-1", nowMs = 10_000L))
        assertNull(cache.get("entry-1", nowMs = 40_000L))
        assertEquals(0, cache.size())

        cache.put("entry-2", "another", nowMs = 50_000L)
        assertEquals(1, cache.size())
        cache.wipeAll()
        assertEquals(0, cache.size())
        assertNull(cache.get("entry-2", nowMs = 50_500L))
    }

    @Test
    fun resolveInitialScreenAlwaysShowsOnboardingWithoutVaultsInRelease() {
        assertEquals(
            AppScreen.ONBOARDING,
            resolveInitialScreen(hasVaults = false, isDebugBuild = false, demoScreen = null),
        )
        // Release builds must ignore EXTRA_DEMO_SCREEN and never load sample data.
        assertEquals(
            AppScreen.ONBOARDING,
            resolveInitialScreen(hasVaults = false, isDebugBuild = false, demoScreen = "vault-home"),
        )
        assertEquals(
            AppScreen.VAULT_HOME,
            resolveInitialScreen(hasVaults = true, isDebugBuild = false, demoScreen = "git-onboarding"),
        )
        assertEquals(
            AppScreen.SECRET_DETAIL,
            resolveInitialScreen(hasVaults = false, isDebugBuild = true, demoScreen = "secret-detail"),
        )
    }

    @Test
    fun vaultConfigStoreRoundTripsPersistedVaultConfigs() {
        val original = listOf(
            PersistedVaultConfig(
                id = "v-12345678",
                alias = "Personal",
                kind = VaultKindUi.VOID_NATIVE,
                localPath = "/files/vaults/v-12345678",
                remoteUrl = "git@github.com:example/vault.git",
                useYubiKey = true,
                yubiKeyApplet = AppletKind.PIV,
                yubiKeySlot = 0x82,
                publicRecipients = listOf("age1pq1example"),
            ),
        )
        val encoded = VaultConfigStore.encodeVaultList(original)
        val decoded = VaultConfigStore.decodeVaultList(encoded)
        assertEquals(original, decoded)

        // Legacy persisted JSON without yubiKeyMlKem768PubKeyHex must deserialize cleanly with null default.
        val legacyJson = """
            [{"id":"v-old","alias":"Legacy","kind":"VOID_NATIVE","localPath":"/files/vaults/v-old","remoteUrl":"git@github.com:a/b.git","useYubiKey":true,"yubiKeyApplet":"PIV","yubiKeySlot":130}]
        """.trimIndent()
        val legacyDecoded = VaultConfigStore.decodeVaultList(legacyJson)
        assertEquals(1, legacyDecoded.size)
        assertNull(legacyDecoded[0].yubiKeyMlKem768PubKeyHex)
    }

    @Test
    fun openPgpKeyFetcherExtractsGitHubOwnerAndNormalizesFingerprint() {
        assertEquals("octocat", OpenPgpKeyFetcher.extractGitHubOwner("git@github.com:octocat/vault.git"))
        assertEquals("octocat", OpenPgpKeyFetcher.extractGitHubOwner("git@github.com:octocat/vault"))
        assertEquals("my-org", OpenPgpKeyFetcher.extractGitHubOwner("https://github.com/my-org/secrets.git"))
        assertEquals("my-org", OpenPgpKeyFetcher.extractGitHubOwner("https://github.com/my-org/secrets/"))
        assertNull(OpenPgpKeyFetcher.extractGitHubOwner("git@gitlab.com:user/vault.git"))
        assertNull(OpenPgpKeyFetcher.extractGitHubOwner("not-a-url"))

        assertEquals("ABCD1234EF567890", OpenPgpKeyFetcher.normalizeFingerprint("0xabcd 1234:ef56 7890"))
        assertNull(OpenPgpKeyFetcher.normalizeFingerprint("   "))
        assertNull(OpenPgpKeyFetcher.normalizeFingerprint("not-hex!"))
    }

    @Test
    fun gatekeeperRequestDefaultsAndEarlyTapHintCopyTransitions() {
        val base = GatekeeperRequest(
            entryTitle = "github.com",
            entryPath = "websites/github.com/alex",
            applet = AppletKind.PIV,
            vaultKindLabel = "void-native",
            slotOrFingerprint = "Slot 82",
            remainingPinAttempts = 3,
            biometricReady = false,
        )
        assertNull(base.earlyTapHint)
        assertEquals(false, base.isListeningForYubiKey)

        val hinted = base.copy(earlyTapHint = "Enter your PIN first, then tap again.")
        assertEquals("Enter your PIN first, then tap again.", hinted.earlyTapHint)

        val listening = hinted.copy(isListeningForYubiKey = true, earlyTapHint = null)
        assertEquals(true, listening.isListeningForYubiKey)
        assertNull(listening.earlyTapHint)
    }
}
