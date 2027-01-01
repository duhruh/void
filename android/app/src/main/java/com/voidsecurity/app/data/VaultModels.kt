package com.voidsecurity.app.data

import com.voidsecurity.core.hardware.AppletKind
import com.voidsecurity.core.hardware.AppLockTimeout
import com.voidsecurity.core.hardware.PinStorageMode
import com.voidsecurity.core.hardware.SshAuthPolicy

enum class VaultKindUi(val label: String, val badge: String) {
    VOID_NATIVE("Void Native (PQ)", "void-native"),
    AGE_GIT("Age + Git", "age"),
    GOPASS_GPG("gopass (OpenPGP)", "gpg"),
}

data class MountedVaultUi(
    val id: String,
    val alias: String,
    val kind: VaultKindUi,
    val localPath: String,
    val remoteUrl: String,
    val entryCount: Int,
    val isPostQuantum: Boolean,
    val indexSealedInStrongBox: Boolean = true,
)

data class VaultEntryUi(
    val id: String,
    val vaultId: String,
    val path: String,
    val folder: String,
    val title: String,
    val username: String?,
    val url: String?,
    val hasTotp: Boolean,
    val totpUri: String? = null,
    val entryType: String = "login",
    val tags: List<String> = emptyList(),
    val isFavorite: Boolean = false,
    val updatedAt: Long = System.currentTimeMillis(),
    val requiredApplet: AppletKind = AppletKind.PIV,
    val secretPreview: String? = null,
    val metadata: Map<String, String> = emptyMap(),
    val notes: String = "",
    val attachmentName: String? = null,
    val attachmentMime: String? = null,
    val conflictOf: String? = null,
    val payloadUnavailable: Boolean = false,
)

data class GatekeeperRequest(
    val entryTitle: String,
    val entryPath: String,
    val applet: AppletKind,
    val vaultKindLabel: String,
    val slotOrFingerprint: String,
    val remainingPinAttempts: Int,
    val biometricReady: Boolean,
    val hasCachedPin: Boolean = false,
    val isListeningForYubiKey: Boolean = false,
    val isDecrypting: Boolean = false,
    val statusText: String? = null,
    val errorText: String? = null,
    val earlyTapHint: String? = null,
    val waitingForFido2Touch: Boolean = false,
    val transportLabel: String = "NFC / USB-C",
    val onConfirm: (pin: String?) -> Unit = {},
    val onStartListening: (pin: String, rememberInRam: Boolean) -> Unit = { _, _ -> },
    val onBackToPin: () -> Unit = {},
)

data class VoidSettingsState(
    val appLockTimeout: AppLockTimeout = AppLockTimeout.MINUTE_1,
    val pinStorageMode: PinStorageMode = PinStorageMode.BIOMETRIC_SEALED,
    val sshAuthPolicy: SshAuthPolicy = SshAuthPolicy.SESSION_WINDOW,
    val clipboardPurgeSeconds: Int = 30,
    val ramCacheSeconds: Int = 45,
    val sealedIndexCacheEnabled: Boolean = true,
    val flagSecureEnabled: Boolean = true,
)

enum class AppScreen {
    ONBOARDING,
    VAULT_HOME,
    SECRET_DETAIL,
    SETTINGS,
    VOID_DROP,
    AUTOFILL_PREVIEW,
}

/** Deterministic sample vault used exclusively by debug `EXTRA_DEMO_SCREEN` screenshot capture. */
object DebugPreviewFixtures {
    val vaults = listOf(
        MountedVaultUi(
            id = "v-native",
            alias = "personal",
            kind = VaultKindUi.VOID_NATIVE,
            localPath = "/data/user/0/com.voidsecurity.app/files/vaults/personal",
            remoteUrl = "git@github.com:example/void-vault.git",
            entryCount = 42,
            isPostQuantum = true,
        ),
        MountedVaultUi(
            id = "v-age",
            alias = "work-infra",
            kind = VaultKindUi.AGE_GIT,
            localPath = "/data/user/0/com.voidsecurity.app/files/vaults/work-infra",
            remoteUrl = "git@github.com:acme/infra-age.git",
            entryCount = 19,
            isPostQuantum = true,
        ),
        MountedVaultUi(
            id = "v-gpg",
            alias = "legacy-pass",
            kind = VaultKindUi.GOPASS_GPG,
            localPath = "/data/user/0/com.voidsecurity.app/files/vaults/legacy-pass",
            remoteUrl = "git@github.com:example/password-store.git",
            entryCount = 128,
            isPostQuantum = false,
        ),
    )

    val entries = listOf(
        VaultEntryUi(
            id = "e-github",
            vaultId = "v-native",
            path = "websites/github.com/alex",
            folder = "websites",
            title = "github.com",
            username = "alex@example.com",
            url = "https://github.com",
            hasTotp = true,
            totpUri = "otpauth://totp/GitHub:alex?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            tags = listOf("dev", "2fa"),
            isFavorite = true,
            requiredApplet = AppletKind.PIV,
            secretPreview = "vK9\$mP2xQ7#nR4wL8zT1cF6h",
            metadata = mapOf(
                "username" to "alex@example.com",
                "url" to "https://github.com",
                "recipient" to "age1yubikey1qgg82… (Slot 82)",
                "cipher" to "mlkem768x25519 + piv-p256",
            ),
            notes = "## Recovery & Access\n- **Hardware 2FA:** YubiKey 5C NFC + Backup 5 NFC\n- **SSH Deploy Key:** Bound to StrongBox ECDSA P-256\n- Never commit `.env` files; use `void run` on desktop.",
        ),
        VaultEntryUi(
            id = "e-cloudflare",
            vaultId = "v-native",
            path = "websites/cloudflare.com/admin",
            folder = "websites",
            title = "cloudflare.com",
            username = "admin@example.org",
            url = "https://dash.cloudflare.com",
            hasTotp = true,
            totpUri = "otpauth://totp/Cloudflare:admin?secret=GEZDGNBVGY3TQOJQ&issuer=Cloudflare",
            tags = listOf("infra"),
            isFavorite = true,
            requiredApplet = AppletKind.FIDO2,
            secretPreview = "cF8!qM4pW2@vX9sK5nB3jR7t",
            metadata = mapOf("username" to "admin@example.org", "url" to "https://dash.cloudflare.com"),
            notes = "Zero Trust & DNS zone management.",
        ),
        VaultEntryUi(
            id = "e-aws",
            vaultId = "v-age",
            path = "cloud/aws-prod/root",
            folder = "cloud",
            title = "aws-prod / root",
            username = "ops@acme.dev",
            url = "https://console.aws.amazon.com",
            hasTotp = true,
            tags = listOf("prod", "break-glass"),
            requiredApplet = AppletKind.PIV,
            secretPreview = "aW5#kL9mN2xQ4pR8tV6yZ1b",
            metadata = mapOf("username" to "ops@acme.dev", "account" to "8421-9031-1142"),
        ),
        VaultEntryUi(
            id = "e-chase",
            vaultId = "v-gpg",
            path = "finance/chase.com/personal",
            folder = "finance",
            title = "chase.com",
            username = "alex.chen",
            url = "https://www.chase.com",
            hasTotp = false,
            tags = listOf("bank", "legacy-gpg"),
            requiredApplet = AppletKind.OPENPGP,
            secretPreview = "bN7%xP3qR9vL2wM8kJ5tC4h",
            metadata = mapOf("username" to "alex.chen", "card" to "OpenPGP DEC 9F3A…7B1C"),
        ),
        VaultEntryUi(
            id = "e-pin",
            vaultId = "v-native",
            path = "pins/YubiKey-5C-NFC/PIV",
            folder = "pins",
            title = "YubiKey-5C-NFC / PIV",
            username = "Slot 82–95",
            url = null,
            hasTotp = false,
            entryType = "pin",
            tags = listOf("hardware"),
            requiredApplet = AppletKind.PIV,
            attachmentName = "recovery-qr.png",
            attachmentMime = "image/png",
        ),
    )
}
