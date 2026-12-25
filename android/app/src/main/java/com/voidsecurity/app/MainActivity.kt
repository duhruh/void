package com.voidsecurity.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.HapticFeedbackConstants
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.fragment.app.FragmentActivity
import com.voidsecurity.app.data.AppScreen
import com.voidsecurity.app.data.DemoVaultFixtures
import com.voidsecurity.app.data.GatekeeperRequest
import com.voidsecurity.app.data.VaultEntryUi
import com.voidsecurity.app.data.VoidSettingsState
import com.voidsecurity.app.security.ScreenLockReceiver
import com.voidsecurity.app.security.VolatileSecretCache
import com.voidsecurity.app.security.VoidClipboardManager
import com.voidsecurity.app.system.ACTION_PWGEN
import com.voidsecurity.app.system.ACTION_QUICK_CREATE
import com.voidsecurity.app.system.EXTRA_DEMO_SCREEN
import com.voidsecurity.app.system.EXTRA_LAUNCH_ACTION
import com.voidsecurity.app.ui.components.NfcGatekeeperSheetContent
import com.voidsecurity.app.ui.screens.AutofillInlinePreviewScreen
import com.voidsecurity.app.ui.screens.OnboardingScreen
import com.voidsecurity.app.ui.screens.PwgenSheetContent
import com.voidsecurity.app.ui.screens.QuickCreateSheetContent
import com.voidsecurity.app.ui.screens.SecretDetailScreen
import com.voidsecurity.app.ui.screens.SettingsScreen
import com.voidsecurity.app.ui.screens.VaultHomeScreen
import com.voidsecurity.app.ui.screens.VoidDropScreen
import com.voidsecurity.app.ui.theme.VoidTheme
import com.voidsecurity.app.ui.theme.VoidThemeMode
import com.voidsecurity.core.hardware.AppletKind
import com.voidsecurity.core.hardware.BiometricCapability
import com.voidsecurity.core.hardware.BiometricVaultKeystore
import com.voidsecurity.core.hardware.YubiKeyTransportManager
import com.voidsecurity.core.sync.OpenSshKeyEncoder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import uniffi.void_core.pwgenPassword

class MainActivity : FragmentActivity() {

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var clipboardManager: VoidClipboardManager
    private lateinit var keystore: BiometricVaultKeystore
    private lateinit var transportManager: YubiKeyTransportManager
    private val secretCache = VolatileSecretCache(defaultTtlMs = 45_000L)
    private lateinit var screenLockReceiver: ScreenLockReceiver

    private val demoScreenState = mutableStateOf<String?>(null)
    private val launchActionState = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Default to FLAG_SECURE (screen-capture & recents protection) from frame zero.
        val demoScreen = intent?.getStringExtra(EXTRA_DEMO_SCREEN)
        demoScreenState.value = demoScreen
        launchActionState.value = intent?.getStringExtra(EXTRA_LAUNCH_ACTION)
        if (demoScreen.isNullOrBlank()) {
            window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE,
            )
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )

        clipboardManager = VoidClipboardManager(this, appScope)
        keystore = BiometricVaultKeystore(this)
        transportManager = YubiKeyTransportManager(this)
        screenLockReceiver = ScreenLockReceiver {
            secretCache.wipeAll()
            keystore.lockNow()
            clipboardManager.clearNow()
        }
        screenLockReceiver.register(this)

        val bioCapability = BiometricCapability.detect(this)
        val hardwareSshKey = runCatching {
            val kp = keystore.getOrCreateHardwareSshKeyPair(requireAuth = false)
            OpenSshKeyEncoder.encodePublicKey(kp.public, "void-android")
        }.getOrDefault("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY… void-android")

        setContent {
            VoidRootApp(
                demoScreen = demoScreenState.value,
                launchAction = launchActionState.value,
                biometricSummary = bioCapability.statusDescription,
                hardwareSshKey = hardwareSshKey,
                clipboardManager = clipboardManager,
                secretCache = secretCache,
                onOpenUrl = { url ->
                    runCatching {
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                    }
                },
                onToggleFlagSecure = { enabled ->
                    if (enabled) {
                        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                },
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val nextDemo = intent.getStringExtra(EXTRA_DEMO_SCREEN)
        demoScreenState.value = nextDemo
        launchActionState.value = intent.getStringExtra(EXTRA_LAUNCH_ACTION)
        if (nextDemo.isNullOrBlank()) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    override fun onDestroy() {
        screenLockReceiver.unregister(this)
        secretCache.wipeAll()
        appScope.cancel()
        super.onDestroy()
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VoidRootApp(
    demoScreen: String?,
    launchAction: String?,
    biometricSummary: String,
    hardwareSshKey: String,
    clipboardManager: VoidClipboardManager,
    secretCache: VolatileSecretCache,
    onOpenUrl: (String) -> Unit,
    onToggleFlagSecure: (Boolean) -> Unit,
) {
    val view = LocalView.current
    val clipboardRemaining by clipboardManager.remainingSeconds.collectAsState()
    var themeMode by remember { mutableStateOf(VoidThemeMode.DARK) }
    var settings by remember { mutableStateOf(VoidSettingsState()) }
    var searchQuery by remember { mutableStateOf("") }
    var selectedVaultId by remember { mutableStateOf<String?>(null) }

    val vaults = remember { DemoVaultFixtures.vaults }
    val entries = remember { mutableStateListOf<VaultEntryUi>().apply { addAll(DemoVaultFixtures.entries) } }

    var activeScreen by remember(demoScreen) {
        mutableStateOf(
            when (demoScreen) {
                "git-onboarding" -> AppScreen.ONBOARDING
                "secret-detail" -> AppScreen.SECRET_DETAIL
                "void-drop" -> AppScreen.VOID_DROP
                "autofill-inline" -> AppScreen.AUTOFILL_PREVIEW
                "settings" -> AppScreen.SETTINGS
                else -> AppScreen.VAULT_HOME
            },
        )
    }
    var selectedEntry by remember(demoScreen) { mutableStateOf<VaultEntryUi?>(entries.firstOrNull()) }
    var decryptedPassword by remember(demoScreen) {
        mutableStateOf(if (demoScreen == "secret-detail") entries.firstOrNull()?.secretPreview else null)
    }
    var showQuickCreate by remember(demoScreen, launchAction) {
        mutableStateOf(demoScreen == "quick-create" || launchAction == ACTION_QUICK_CREATE)
    }
    var quickCreateDomain by remember(demoScreen) { mutableStateOf(if (demoScreen == "quick-create") "github.com" else "") }
    var quickCreateUser by remember(demoScreen) { mutableStateOf(if (demoScreen == "quick-create") "david@duhruh.com" else "") }
    var showPwgen by remember(launchAction) { mutableStateOf(launchAction == ACTION_PWGEN) }
    var gatekeeperRequest by remember(demoScreen) {
        mutableStateOf(
            if (demoScreen == "nfc-gatekeeper") {
                GatekeeperRequest(
                    entryTitle = "github.com",
                    entryPath = "websites/github.com/david",
                    applet = AppletKind.PIV,
                    vaultKindLabel = "void-native",
                    slotOrFingerprint = "Slot 82 · age1yubikey1qgg82…",
                    remainingPinAttempts = 3,
                    biometricReady = true,
                )
            } else {
                null
            },
        )
    }
    var deviceCode by remember(demoScreen) {
        mutableStateOf(if (demoScreen == "git-onboarding") "VOID-48K9" else null)
    }
    val fixedDemoTotpTs = if (demoScreen == "secret-detail") 1735140012L else null

    VoidTheme(themeMode = themeMode) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
            contentColor = MaterialTheme.colorScheme.onBackground,
        ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding()
                .background(MaterialTheme.colorScheme.background),
        ) {
            when (activeScreen) {
                AppScreen.ONBOARDING -> OnboardingScreen(
                    hardwareSshPublicKey = hardwareSshKey,
                    deviceCode = deviceCode,
                    biometricSummary = biometricSummary,
                    onConnectGitHub = {
                        deviceCode = "VOID-48K9"
                        onOpenUrl("https://github.com/login/device")
                    },
                    onCopySshKey = {
                        clipboardManager.copySecret("SSH Public Key", hardwareSshKey, 0)
                    },
                    onOpenGitHubKeyPage = {
                        onOpenUrl(OpenSshKeyEncoder.buildGitHubKeyDeepLink(null))
                    },
                    onTapYubiKeyDiscover = {
                        gatekeeperRequest = GatekeeperRequest(
                            entryTitle = "YubiKey Discovery",
                            entryPath = "PIV (82–95) · FIDO2 hmac · OpenPGP DEC",
                            applet = AppletKind.PIV,
                            vaultKindLabel = "Triple-Applet",
                            slotOrFingerprint = "Single tap inspects all 3 applets",
                            remainingPinAttempts = 3,
                            biometricReady = true,
                            onConfirm = { gatekeeperRequest = null },
                        )
                    },
                    onFinishSetup = { activeScreen = AppScreen.VAULT_HOME },
                )

                AppScreen.VAULT_HOME -> VaultHomeScreen(
                    vaults = vaults,
                    selectedVaultId = selectedVaultId,
                    entries = entries,
                    searchQuery = searchQuery,
                    clipboardRemainingSec = clipboardRemaining,
                    onSearchChange = { searchQuery = it },
                    onSelectVault = { selectedVaultId = it },
                    onOpenEntry = { entry ->
                        selectedEntry = entry
                        decryptedPassword = secretCache.get(entry.id)
                        activeScreen = AppScreen.SECRET_DETAIL
                    },
                    onInstantCreate = { domain, username, path ->
                        val generated = runCatching {
                            pwgenPassword(24u, true, true, true, false, false)
                        }.getOrDefault("vK9mP2xQ7nR4wL8zT1cF6hB3")
                        val newEntry = VaultEntryUi(
                            id = "e-${System.currentTimeMillis()}",
                            vaultId = selectedVaultId ?: vaults.first().id,
                            path = path,
                            folder = "websites",
                            title = domain,
                            username = username,
                            url = "https://$domain",
                            hasTotp = false,
                            secretPreview = generated,
                            metadata = mapOf("username" to username, "url" to "https://$domain"),
                        )
                        entries.add(0, newEntry)
                        secretCache.put(newEntry.id, generated)
                        clipboardManager.copySecret("Password ($domain)", generated, settings.clipboardPurgeSeconds)
                        searchQuery = ""
                        view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                    },
                    onOpenQuickCreate = { domain, user ->
                        quickCreateDomain = domain
                        quickCreateUser = user
                        showQuickCreate = true
                    },
                    onOpenPwgen = { showPwgen = true },
                    onOpenVoidDrop = { activeScreen = AppScreen.VOID_DROP },
                    onOpenSettings = { activeScreen = AppScreen.SETTINGS },
                    onSyncAll = { view.performHapticFeedback(HapticFeedbackConstants.CONFIRM) },
                )

                AppScreen.SECRET_DETAIL -> {
                    val entry = selectedEntry ?: entries.first()
                    SecretDetailScreen(
                        entry = entry,
                        decryptedPassword = decryptedPassword,
                        onBack = { activeScreen = AppScreen.VAULT_HOME },
                        onUnlockWithYubiKey = {
                            gatekeeperRequest = GatekeeperRequest(
                                entryTitle = entry.title,
                                entryPath = entry.path,
                                applet = entry.requiredApplet,
                                vaultKindLabel = vaults.firstOrNull { it.id == entry.vaultId }?.kind?.badge ?: "void-native",
                                slotOrFingerprint = entry.metadata["recipient"] ?: entry.metadata["card"] ?: "Hardware Key Slot",
                                remainingPinAttempts = 3,
                                biometricReady = true,
                                waitingForFido2Touch = entry.requiredApplet == AppletKind.FIDO2,
                                onConfirm = {
                                    val pw = entry.secretPreview ?: "decrypted-in-ram"
                                    secretCache.put(entry.id, pw)
                                    decryptedPassword = pw
                                    gatekeeperRequest = null
                                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                },
                            )
                        },
                        onCopy = { label, value ->
                            clipboardManager.copySecret(label, value, settings.clipboardPurgeSeconds)
                            view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                        },
                        onEdit = {
                            quickCreateDomain = entry.title
                            quickCreateUser = entry.username.orEmpty()
                            showQuickCreate = true
                        },
                        onDelete = {
                            entries.removeAll { it.id == entry.id }
                            secretCache.wipeAll()
                            activeScreen = AppScreen.VAULT_HOME
                        },
                        onOpenAttachment = {
                            activeScreen = AppScreen.VOID_DROP
                        },
                        fixedTotpUnixSeconds = fixedDemoTotpTs,
                    )
                }

                AppScreen.VOID_DROP -> VoidDropScreen(
                    onBack = { activeScreen = AppScreen.VAULT_HOME },
                    onScanDesktopQr = { view.performHapticFeedback(HapticFeedbackConstants.CONFIRM) },
                    onCreateDrop = { view.performHapticFeedback(HapticFeedbackConstants.CONFIRM) },
                )

                AppScreen.AUTOFILL_PREVIEW -> AutofillInlinePreviewScreen(
                    onBack = { activeScreen = AppScreen.VAULT_HOME },
                )

                AppScreen.SETTINGS -> SettingsScreen(
                    settings = settings,
                    themeMode = themeMode,
                    onBack = { activeScreen = AppScreen.VAULT_HOME },
                    onUpdateSettings = { next ->
                        settings = next
                        onToggleFlagSecure(next.flagSecureEnabled)
                    },
                    onCycleTheme = {
                        val all = VoidThemeMode.entries
                        themeMode = all[(all.indexOf(themeMode) + 1) % all.size]
                    },
                )
            }

            // Glassmorphic Void NFC Gatekeeper Overlay (renders directly when active)
            gatekeeperRequest?.let { req ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0xA608070D)),
                    contentAlignment = Alignment.BottomCenter,
                ) {
                    NfcGatekeeperSheetContent(
                        request = req,
                        onBiometricUnlock = {
                            req.onConfirm(null)
                            view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                        },
                        onCancel = { gatekeeperRequest = null },
                    )
                }
            }

            // Quick Create Overlay
            if (showQuickCreate) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0xA608070D)),
                    contentAlignment = Alignment.BottomCenter,
                ) {
                    QuickCreateSheetContent(
                        initialDomain = quickCreateDomain,
                        initialUsername = quickCreateUser,
                        existingPaths = entries.map { it.path }.toSet(),
                        onSave = { path, pw, meta ->
                            val newEntry = VaultEntryUi(
                                id = "e-${System.currentTimeMillis()}",
                                vaultId = selectedVaultId ?: vaults.first().id,
                                path = path,
                                folder = path.substringBefore('/'),
                                title = quickCreateDomain.ifBlank { path.substringAfterLast('/') },
                                username = meta["username"],
                                url = meta["url"],
                                hasTotp = false,
                                secretPreview = pw,
                                metadata = meta,
                            )
                            entries.add(0, newEntry)
                            secretCache.put(newEntry.id, pw)
                            clipboardManager.copySecret("Password", pw, settings.clipboardPurgeSeconds)
                            showQuickCreate = false
                            view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                        },
                        onDismiss = { showQuickCreate = false },
                    )
                }
            }

            // Password Generator Overlay
            if (showPwgen) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0xA608070D)),
                    contentAlignment = Alignment.BottomCenter,
                ) {
                    PwgenSheetContent(
                        onCopy = { pw ->
                            clipboardManager.copySecret("Generated Password", pw, settings.clipboardPurgeSeconds)
                        },
                        onDismiss = { showPwgen = false },
                    )
                }
            }
        }
        }
    }
}
