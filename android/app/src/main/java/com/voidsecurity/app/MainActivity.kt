package com.voidsecurity.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.HapticFeedbackConstants
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.fragment.app.FragmentActivity
import com.voidsecurity.app.data.AppScreen
import com.voidsecurity.app.data.DebugPreviewFixtures
import com.voidsecurity.app.data.GatekeeperRequest
import com.voidsecurity.app.data.ImportedOpenPgpKey
import com.voidsecurity.app.data.MountedVaultUi
import com.voidsecurity.app.data.OpenPgpKeyFetcher
import com.voidsecurity.app.data.PersistedVaultConfig
import com.voidsecurity.app.data.StatusBannerState
import com.voidsecurity.app.data.StatusBannerTone
import com.voidsecurity.app.data.VaultDecryptResult
import com.voidsecurity.app.data.VaultEntryUi
import com.voidsecurity.app.data.VaultIndexUnlockResult
import com.voidsecurity.app.data.VaultKindUi
import com.voidsecurity.app.data.VaultRefreshDiff
import com.voidsecurity.app.data.VaultRepositoryManager
import com.voidsecurity.app.data.VaultSetupResult
import com.voidsecurity.app.data.VaultSyncFormatter
import com.voidsecurity.app.data.VaultWriteResult
import com.voidsecurity.app.data.VoidSettingsState
import com.voidsecurity.app.data.resolveInitialScreen
import com.voidsecurity.app.drop.VoidDropCrypto
import com.voidsecurity.app.media.DecryptedVaultPayload
import com.voidsecurity.app.media.VaultContentKind
import com.voidsecurity.app.media.VaultPayloadClassifier
import com.voidsecurity.app.security.ScreenLockReceiver
import com.voidsecurity.app.security.VolatileSecretCache
import com.voidsecurity.app.security.VoidClipboardManager
import com.voidsecurity.app.system.ACTION_PWGEN
import com.voidsecurity.app.system.ACTION_QUICK_CREATE
import com.voidsecurity.app.system.EXTRA_DEMO_SCREEN
import com.voidsecurity.app.system.EXTRA_LAUNCH_ACTION
import com.voidsecurity.app.ui.components.NfcGatekeeperSheetContent
import com.voidsecurity.app.ui.components.QrScannerOverlay
import com.voidsecurity.app.ui.screens.AutofillInlinePreviewScreen
import com.voidsecurity.app.ui.screens.OnboardingScreen
import com.voidsecurity.app.ui.screens.OnboardingSubmission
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
import com.voidsecurity.core.hardware.YubiKeyDiscoveryResult
import com.voidsecurity.core.hardware.YubiKeyTransportManager
import com.voidsecurity.core.sync.GitHubDeviceFlowClient
import com.voidsecurity.core.sync.OpenSshKeyEncoder
import com.yubico.yubikit.core.YubiKeyDevice
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.void_core.pwgenPassword

class MainActivity : FragmentActivity() {

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var clipboardManager: VoidClipboardManager
    private lateinit var keystore: BiometricVaultKeystore
    private lateinit var transportManager: YubiKeyTransportManager
    private lateinit var vaultRepo: VaultRepositoryManager
    private val secretCache = VolatileSecretCache(defaultTtlMs = 45_000L)
    @Volatile
    private var activePayloadRef: DecryptedVaultPayload? = null
    private lateinit var screenLockReceiver: ScreenLockReceiver

    private val demoScreenState = mutableStateOf<String?>(null)
    private val launchActionState = mutableStateOf<String?>(null)
    private val lastDiscoveryState = mutableStateOf<YubiKeyDiscoveryResult?>(null)
    private val isDiscoveringYubiKey = mutableStateOf(false)
    private val pendingHardwareAction = mutableStateOf<((YubiKeyDevice, String) -> Unit)?>(null)
    private val idleNfcTapHandler = mutableStateOf<((YubiKeyDevice) -> Unit)?>(null)
    private val onScreenLockCallback = mutableStateOf<(() -> Unit)?>(null)
    private val decryptInFlight = AtomicBoolean(false)

    private fun runDecryptSync(device: YubiKeyDevice, onDeviceSync: (YubiKeyDevice) -> Boolean) {
        // Run NFC IsoDep work SYNCHRONOUSLY on YubiKit's active worker thread
        // WITHOUT calling stopListening() first (disableReaderMode kills IsoDep!).
        if (decryptInFlight.compareAndSet(false, true)) {
            val finished = try {
                onDeviceSync(device)
            } catch (_: Throwable) {
                false
            }
            if (finished) {
                runOnUiThread {
                    pendingHardwareAction.value = null
                    decryptInFlight.set(false)
                    transportManager.stopListening(this@MainActivity, applyCooldown = true)
                }
            } else {
                decryptInFlight.set(false)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val rawDemo = intent?.getStringExtra(EXTRA_DEMO_SCREEN)
        val allowDemo = BuildConfig.DEBUG && !rawDemo.isNullOrBlank()
        demoScreenState.value = if (allowDemo) rawDemo else null
        launchActionState.value = intent?.getStringExtra(EXTRA_LAUNCH_ACTION)

        // Default to FLAG_SECURE (screen-capture & recents protection) for all real launches.
        if (!allowDemo) {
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
        vaultRepo = (application as VoidApplication).vaultRepository
        screenLockReceiver = ScreenLockReceiver {
            onScreenLockCallback.value?.invoke()
            activePayloadRef?.wipe()
            activePayloadRef = null
            secretCache.wipeAll()
            keystore.lockNow()
            clipboardManager.clearNow()
        }
        screenLockReceiver.register(this)

        val bioCapability = BiometricCapability.detect(this)
        val hardwareSshKey = runCatching {
            val kp = keystore.getOrCreateHardwareSshKeyPair(requireAuth = false)
            OpenSshKeyEncoder.encodePublicKey(kp.public, "void-android")
        }.getOrDefault("")

        setContent {
            VoidRootApp(
                isDemoPreview = allowDemo,
                demoScreen = demoScreenState.value,
                launchAction = launchActionState.value,
                biometricSummary = bioCapability.statusDescription,
                hardwareSshKey = hardwareSshKey,
                vaultRepo = vaultRepo,
                keystore = keystore,
                transportManager = transportManager,
                clipboardManager = clipboardManager,
                secretCache = secretCache,
                onActivePayloadChanged = { next ->
                    val prev = activePayloadRef
                    if (prev !== next) {
                        prev?.wipe()
                    }
                    activePayloadRef = next
                },
                yubiKeyDiscovery = lastDiscoveryState.value,
                isDiscoveringYubiKey = isDiscoveringYubiKey.value,
                onClearDiscovery = { lastDiscoveryState.value = null },
                onRegisterIdleNfcTapHandler = { handler -> idleNfcTapHandler.value = handler },
                onRegisterScreenLockCallback = { cb -> onScreenLockCallback.value = cb },
                onStartYubiKeyDiscovery = { onDone ->
                    isDiscoveringYubiKey.value = true
                    pendingHardwareAction.value = { device, label ->
                        val discovered = transportManager.discoverAllApplets(device, label)
                        runOnUiThread {
                            lastDiscoveryState.value = discovered
                            isDiscoveringYubiKey.value = false
                            transportManager.stopListening(this@MainActivity, applyCooldown = true)
                            pendingHardwareAction.value = null
                            onDone(discovered)
                        }
                    }
                    transportManager.startListening(this@MainActivity) { device, label ->
                        pendingHardwareAction.value?.invoke(device, label)
                    }
                },
                onStartYubiKeyDecryptListening = { onDeviceSync ->
                    isDiscoveringYubiKey.value = false
                    decryptInFlight.set(false)
                    pendingHardwareAction.value = { device, _ ->
                        runDecryptSync(device, onDeviceSync)
                    }
                    transportManager.startListening(this@MainActivity) { device, label ->
                        pendingHardwareAction.value?.invoke(device, label)
                    }
                },
                onRunDirectYubiKeyDecrypt = { device, onDeviceSync ->
                    isDiscoveringYubiKey.value = false
                    pendingHardwareAction.value = { retryDevice, _ ->
                        runDecryptSync(retryDevice, onDeviceSync)
                    }
                    if (decryptInFlight.compareAndSet(false, true)) {
                        val finished = try {
                            onDeviceSync(device)
                        } catch (_: Throwable) {
                            false
                        }
                        if (finished) {
                            runOnUiThread {
                                pendingHardwareAction.value = null
                                decryptInFlight.set(false)
                                transportManager.stopListening(this@MainActivity, applyCooldown = true)
                            }
                        } else {
                            runOnUiThread {
                                decryptInFlight.set(false)
                                pendingHardwareAction.value = { retryDevice, _ ->
                                    runDecryptSync(retryDevice, onDeviceSync)
                                }
                                transportManager.startListening(this@MainActivity) { retryDevice, label ->
                                    pendingHardwareAction.value?.invoke(retryDevice, label)
                                }
                            }
                        }
                    }
                },
                onStopYubiKeyListening = {
                    isDiscoveringYubiKey.value = false
                    decryptInFlight.set(false)
                    pendingHardwareAction.value = null
                    transportManager.stopListening(this@MainActivity, applyCooldown = false)
                },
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
        val rawDemo = intent.getStringExtra(EXTRA_DEMO_SCREEN)
        val allowDemo = BuildConfig.DEBUG && !rawDemo.isNullOrBlank()
        demoScreenState.value = if (allowDemo) rawDemo else null
        launchActionState.value = intent.getStringExtra(EXTRA_LAUNCH_ACTION)
        if (!allowDemo) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    override fun onResume() {
        super.onResume()
        transportManager.startForegroundNfcGuard(this@MainActivity) { device ->
            idleNfcTapHandler.value?.invoke(device)
        }
        if (pendingHardwareAction.value != null) {
            transportManager.startListening(this@MainActivity) { device, label ->
                pendingHardwareAction.value?.invoke(device, label)
            }
        }
    }

    override fun onPause() {
        transportManager.stopForegroundNfcGuard(this, clearHandlers = false)
        super.onPause()
    }

    override fun onDestroy() {
        pendingHardwareAction.value = null
        idleNfcTapHandler.value = null
        onScreenLockCallback.value = null
        transportManager.stopForegroundNfcGuard(this, clearHandlers = true)
        screenLockReceiver.unregister(this)
        activePayloadRef?.wipe()
        activePayloadRef = null
        secretCache.wipeAll()
        appScope.cancel()
        super.onDestroy()
    }
}

private fun extractGitHubRepoSlug(remoteUrl: String): String? {
    val trimmed = remoteUrl.trim()
    val ssh = Regex("""git@github\.com:([^/]+/[^/]+?)(?:\.git)?$""").find(trimmed)
    if (ssh != null) return ssh.groupValues[1]
    val https = Regex("""https://github\.com/([^/]+/[^/]+?)(?:\.git)?/?$""").find(trimmed)
    return https?.groupValues?.get(1)
}

private fun isPinErrorMessage(msg: String): Boolean {
    return msg.contains("invalid pin", ignoreCase = true) ||
        msg.contains("wrong pin", ignoreCase = true) ||
        msg.contains("pin required", ignoreCase = true) ||
        msg.contains("lockout", ignoreCase = true) ||
        msg.contains("63c", ignoreCase = true)
}

private fun parseRemainingPinAttempts(msg: String): Int? {
    val match = Regex("""(\d+)\s+attempt""", RegexOption.IGNORE_CASE).find(msg)
    return match?.groupValues?.get(1)?.toIntOrNull()
}

private data class IdleNfcSnapshot(
    val activeScreen: AppScreen,
    val gatekeeperOpen: Boolean,
    val gatekeeperIsListening: Boolean,
    val gatekeeperRemainingAttempts: Int,
    val gatekeeperApplet: AppletKind?,
    val gatekeeperHasCachedPin: Boolean,
    val draftPin: String,
    val rememberPin: Boolean,
    val directRunner: ((ByteArray) -> ((YubiKeyDevice) -> Boolean))?,
    val hasLockedVaults: Boolean,
    val secretIsLocked: Boolean,
    val overlayBlocking: Boolean,
)

@Composable
private fun VoidRootApp(
    isDemoPreview: Boolean,
    demoScreen: String?,
    launchAction: String?,
    biometricSummary: String,
    hardwareSshKey: String,
    vaultRepo: VaultRepositoryManager,
    keystore: BiometricVaultKeystore,
    transportManager: YubiKeyTransportManager,
    clipboardManager: VoidClipboardManager,
    secretCache: VolatileSecretCache,
    onActivePayloadChanged: (DecryptedVaultPayload?) -> Unit,
    yubiKeyDiscovery: YubiKeyDiscoveryResult?,
    isDiscoveringYubiKey: Boolean,
    onClearDiscovery: () -> Unit,
    onRegisterIdleNfcTapHandler: ((YubiKeyDevice) -> Unit) -> Unit,
    onRegisterScreenLockCallback: (() -> Unit) -> Unit,
    onStartYubiKeyDiscovery: ((YubiKeyDiscoveryResult) -> Unit) -> Unit,
    onStartYubiKeyDecryptListening: ((YubiKeyDevice) -> Boolean) -> Unit,
    onRunDirectYubiKeyDecrypt: (YubiKeyDevice, (YubiKeyDevice) -> Boolean) -> Unit,
    onStopYubiKeyListening: () -> Unit,
    onOpenUrl: (String) -> Unit,
    onToggleFlagSecure: (Boolean) -> Unit,
) {
    val view = LocalView.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboardRemaining by clipboardManager.remainingSeconds.collectAsState()

    var themeMode by remember { mutableStateOf(VoidThemeMode.DARK) }
    var settings by remember { mutableStateOf(VoidSettingsState()) }
    var searchQuery by remember { mutableStateOf("") }
    var selectedVaultId by remember { mutableStateOf<String?>(null) }
    var statusBanner by remember { mutableStateOf<StatusBannerState?>(null) }
    var isSyncing by remember { mutableStateOf(false) }
    var quickCreateSaving by remember { mutableStateOf(false) }
    var quickCreateError by remember { mutableStateOf<String?>(null) }
    var recentlyAddedEntryIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var lockedVaultIds by remember { mutableStateOf<Set<String>>(emptySet()) }

    LaunchedEffect(statusBanner) {
        val dismissAfter = statusBanner?.autoDismissMs ?: return@LaunchedEffect
        delay(dismissAfter)
        statusBanner = null
    }

    LaunchedEffect(recentlyAddedEntryIds) {
        if (recentlyAddedEntryIds.isEmpty()) return@LaunchedEffect
        delay(4500L)
        recentlyAddedEntryIds = emptySet()
    }

    fun performErrorHaptic() {
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            HapticFeedbackConstants.REJECT
        } else {
            HapticFeedbackConstants.LONG_PRESS
        }
        view.performHapticFeedback(code)
    }

    val persistedVaults = remember { mutableStateListOf<PersistedVaultConfig>() }
    val vaults = remember { mutableStateListOf<MountedVaultUi>() }
    val entries = remember { mutableStateListOf<VaultEntryUi>() }

    // Seed data strictly from real persisted vaults, or DebugPreviewFixtures ONLY in debug screenshot mode.
    val initialLoaded = remember(isDemoPreview) {
        if (isDemoPreview) {
            vaults.clear()
            vaults.addAll(DebugPreviewFixtures.vaults)
            entries.clear()
            entries.addAll(DebugPreviewFixtures.entries)
            true
        } else {
            persistedVaults.clear()
            persistedVaults.addAll(vaultRepo.listVaultConfigs())
            vaults.clear()
            vaults.addAll(persistedVaults.map { it.toUi(0) })
            persistedVaults.isNotEmpty()
        }
    }

    var activeScreen by remember(demoScreen, isDemoPreview) {
        mutableStateOf(
            resolveInitialScreen(
                hasVaults = initialLoaded,
                isDebugBuild = BuildConfig.DEBUG,
                demoScreen = demoScreen,
            ),
        )
    }

    var selectedEntry by remember(demoScreen) { mutableStateOf<VaultEntryUi?>(entries.firstOrNull()) }
    var decryptedPayload by remember(demoScreen) { mutableStateOf<DecryptedVaultPayload?>(null) }
    var decryptedPassword by remember(demoScreen) {
        mutableStateOf(if (isDemoPreview && demoScreen == "secret-detail") entries.firstOrNull()?.secretPreview else null)
    }
    var decryptedMetadata by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var decryptedNotes by remember { mutableStateOf("") }
    var decryptedTotpUri by remember { mutableStateOf<String?>(null) }
    var secretDetailStatus by remember { mutableStateOf<String?>(null) }
    var secretDetailError by remember { mutableStateOf<String?>(null) }

    fun clearDecryptedState() {
        decryptedPayload?.wipe()
        decryptedPayload = null
        onActivePayloadChanged(null)
        decryptedPassword = null
        decryptedMetadata = emptyMap()
        decryptedNotes = ""
        decryptedTotpUri = null
    }

    fun applyDecryptedPayload(
        entry: VaultEntryUi,
        payload: DecryptedVaultPayload,
        autoCopyPassword: Boolean,
    ) {
        val prev = decryptedPayload
        if (prev !== payload) {
            prev?.wipe()
        }
        decryptedPayload = payload
        onActivePayloadChanged(payload)
        decryptedMetadata = payload.metadata
        decryptedNotes = payload.notes
        decryptedTotpUri = payload.totpUri
        secretDetailError = null
        val isSafePassword = payload.isPassword &&
            payload.password.isNotBlank() &&
            payload.password.length <= VaultPayloadClassifier.MAX_CLIPBOARD_PASSWORD_LEN
        if (isSafePassword) {
            secretCache.put(entry.id, payload.password)
            decryptedPassword = payload.password
            if (autoCopyPassword) {
                clipboardManager.copySecret(
                    "Password (${entry.title})",
                    payload.password,
                    settings.clipboardPurgeSeconds,
                )
                secretDetailStatus = "Decrypted - Password copied (auto-clears in ${settings.clipboardPurgeSeconds}s)"
            }
        } else {
            decryptedPassword = null
            if (!payload.isPassword) {
                secretDetailStatus = "Decrypted ${payload.filename} (${VaultPayloadClassifier.formatByteSize(payload.byteSize)}) in RAM"
            }
        }
    }

    var showQuickCreate by remember(demoScreen, launchAction) {
        mutableStateOf((isDemoPreview && demoScreen == "quick-create") || launchAction == ACTION_QUICK_CREATE)
    }
    var quickCreateDomain by remember(demoScreen) {
        mutableStateOf(if (isDemoPreview && demoScreen == "quick-create") "github.com" else "")
    }
    var quickCreateUser by remember(demoScreen) {
        mutableStateOf(if (isDemoPreview && demoScreen == "quick-create") "alex@example.com" else "")
    }
    var showPwgen by remember(launchAction) { mutableStateOf(launchAction == ACTION_PWGEN) }
    var showQrScanner by remember { mutableStateOf(false) }
    var scannedDrop by remember { mutableStateOf<VoidDropCrypto.ParsedDropLink?>(null) }
    var dropError by remember { mutableStateOf<String?>(null) }

    var onboardingBusy by remember { mutableStateOf(false) }
    var onboardingError by remember { mutableStateOf<String?>(null) }
    var importedGpgKey by remember { mutableStateOf<ImportedOpenPgpKey?>(null) }
    var gpgImportBusy by remember { mutableStateOf(false) }
    var gpgImportMessage by remember { mutableStateOf<String?>(null) }
    var pendingGpgPickVaultId by remember { mutableStateOf<String?>(null) }
    var pendingGpgPickExpectedFp by remember { mutableStateOf<String?>(null) }
    var deviceCode by remember(demoScreen) {
        mutableStateOf(if (isDemoPreview && demoScreen == "git-onboarding") "VOID-48K9" else null)
    }
    var githubStatus by remember { mutableStateOf<String?>(null) }

    val gpgFilePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        val targetVaultId = pendingGpgPickVaultId
        val expectedFp = pendingGpgPickExpectedFp
        pendingGpgPickVaultId = null
        pendingGpgPickExpectedFp = null
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val rawBytes = runCatching {
                context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            }.getOrNull()
            if (rawBytes == null || rawBytes.isEmpty()) {
                val msg = "Could not read the selected public GPG key file."
                if (targetVaultId != null) {
                    statusBanner = StatusBannerState(message = msg, tone = StatusBannerTone.ERROR)
                } else {
                    gpgImportMessage = msg
                }
                return@launch
            }
            if (targetVaultId != null) {
                vaultRepo.importGpgPublicKey(
                    vaultId = targetVaultId,
                    rawBytes = rawBytes,
                    expectedDecFingerprintHex = expectedFp,
                    sourceLabel = "Imported file",
                ).onSuccess { info ->
                    val mismatch = info.matchesCardDecKey == false
                    val msg = buildString {
                        append("Imported GPG public key (${info.primaryFingerprintHex.takeLast(8)}).")
                        if (mismatch) {
                            append(" Warning: fingerprint did not match vault GPG ID.")
                        }
                    }
                    statusBanner = StatusBannerState(
                        message = msg,
                        tone = if (mismatch) StatusBannerTone.WARNING else StatusBannerTone.SUCCESS,
                        autoDismissMs = if (mismatch) null else 4500L,
                    )
                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                }.onFailure { err ->
                    statusBanner = StatusBannerState(
                        message = err.message ?: "Failed to import GPG public key.",
                        tone = StatusBannerTone.ERROR,
                    )
                    performErrorHaptic()
                }
            } else {
                gpgImportBusy = true
                runCatching {
                    OpenPgpKeyFetcher.validateAndNormalize(
                        rawBytes = rawBytes,
                        expectedDecFingerprintHex = expectedFp,
                        sourceLabel = "Imported file",
                    )
                }.onSuccess { info ->
                    importedGpgKey = info
                    gpgImportMessage = if (info.matchesCardDecKey == false) {
                        "Imported key does not match your YubiKey DEC fingerprint."
                    } else {
                        "Verified public GPG key (${info.primaryFingerprintHex.takeLast(8)})."
                    }
                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                }.onFailure { err ->
                    gpgImportMessage = err.message ?: "Invalid OpenPGP public key file."
                }
                gpgImportBusy = false
            }
        }
    }

    val githubClientId = BuildConfig.VOID_GITHUB_CLIENT_ID
    val githubDeviceFlowAvailable = githubClientId.isNotBlank()

    var gatekeeperRequest by remember(demoScreen) {
        mutableStateOf(
            if (isDemoPreview && demoScreen == "nfc-gatekeeper") {
                GatekeeperRequest(
                    entryTitle = "github.com",
                    entryPath = "websites/github.com/alex",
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
    var gatekeeperDraftPin by remember { mutableStateOf("") }
    var gatekeeperRememberPin by remember { mutableStateOf(true) }
    var gatekeeperDirectDecryptRunner by remember { mutableStateOf<((ByteArray) -> ((YubiKeyDevice) -> Boolean))?>(null) }
    var onboardingNfcHint by remember { mutableStateOf<String?>(null) }
    val idleSnapshotRef = remember { arrayOfNulls<IdleNfcSnapshot>(1) }

    LaunchedEffect(gatekeeperRequest == null) {
        if (gatekeeperRequest == null) {
            gatekeeperDraftPin = ""
            gatekeeperDirectDecryptRunner = null
        }
    }

    LaunchedEffect(onboardingNfcHint) {
        if (onboardingNfcHint == null) return@LaunchedEffect
        delay(3500L)
        onboardingNfcHint = null
    }

    SideEffect {
        idleSnapshotRef[0] = IdleNfcSnapshot(
            activeScreen = activeScreen,
            gatekeeperOpen = gatekeeperRequest != null,
            gatekeeperIsListening = gatekeeperRequest?.isListeningForYubiKey == true,
            gatekeeperRemainingAttempts = gatekeeperRequest?.remainingPinAttempts ?: 3,
            gatekeeperApplet = gatekeeperRequest?.applet,
            gatekeeperHasCachedPin = gatekeeperRequest?.hasCachedPin == true,
            draftPin = gatekeeperDraftPin,
            rememberPin = gatekeeperRememberPin,
            directRunner = gatekeeperDirectDecryptRunner,
            hasLockedVaults = lockedVaultIds.isNotEmpty(),
            secretIsLocked = decryptedPassword == null && decryptedPayload == null,
            overlayBlocking = showQuickCreate || showPwgen || showQrScanner,
        )
    }

    LaunchedEffect(Unit) {
        onRegisterScreenLockCallback {
            gatekeeperDraftPin = ""
            gatekeeperDirectDecryptRunner = null
        }
        onRegisterIdleNfcTapHandler { device ->
            val snap = idleSnapshotRef[0] ?: return@onRegisterIdleNfcTapHandler
            if (snap.gatekeeperOpen && !snap.gatekeeperIsListening) {
                if (snap.gatekeeperRemainingAttempts <= 1) {
                    scope.launch(Dispatchers.Main.immediate) {
                        performErrorHaptic()
                    }
                    return@onRegisterIdleNfcTapHandler
                }
                val applet = snap.gatekeeperApplet
                val readyPin = when {
                    snap.draftPin.isNotBlank() -> snap.draftPin.toByteArray(Charsets.UTF_8)
                    snap.gatekeeperHasCachedPin && applet != null -> keystore.getCachedPinFromRam(applet)
                    else -> null
                }
                val runnerFactory = snap.directRunner
                if (readyPin != null && runnerFactory != null) {
                    if (snap.draftPin.isNotBlank() && snap.rememberPin && applet != null) {
                        keystore.cachePinInRam(applet, readyPin)
                    }
                    scope.launch(Dispatchers.Main.immediate) {
                        gatekeeperDraftPin = ""
                        gatekeeperRequest = gatekeeperRequest?.copy(
                            isListeningForYubiKey = true,
                            isDecrypting = true,
                            statusText = "YubiKey detected — decrypting, keep holding steady…",
                            earlyTapHint = null,
                            errorText = null,
                        )
                        view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                    }
                    onRunDirectYubiKeyDecrypt(device, runnerFactory(readyPin))
                } else {
                    scope.launch(Dispatchers.Main.immediate) {
                        view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                        gatekeeperRequest = gatekeeperRequest?.copy(
                            earlyTapHint = "YubiKey detected — enter your PIN first, then lift and tap again.",
                        )
                    }
                }
                return@onRegisterIdleNfcTapHandler
            }
            if (!snap.gatekeeperOpen && !snap.overlayBlocking) {
                when (snap.activeScreen) {
                    AppScreen.ONBOARDING -> {
                        scope.launch(Dispatchers.Main.immediate) {
                            view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                            onboardingNfcHint = "YubiKey detected — tap 'Tap YubiKey to Discover Applets' when ready."
                        }
                    }
                    AppScreen.SECRET_DETAIL -> {
                        if (snap.secretIsLocked) {
                            scope.launch(Dispatchers.Main.immediate) {
                                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                                secretDetailStatus = "YubiKey detected — tap Decrypt with YubiKey first."
                            }
                        }
                    }
                    AppScreen.VAULT_HOME -> {
                        scope.launch(Dispatchers.Main.immediate) {
                            view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                            statusBanner = StatusBannerState(
                                message = if (snap.hasLockedVaults) {
                                    "YubiKey detected — tap Unlock on a locked vault first."
                                } else {
                                    "YubiKey detected — open a secret and tap Decrypt when ready."
                                },
                                tone = StatusBannerTone.INFO,
                                autoDismissMs = 3000L,
                            )
                        }
                    }
                    else -> Unit
                }
            }
        }
    }
    val fixedDemoTotpTs = if (isDemoPreview && demoScreen == "secret-detail") 1735140012L else null

    val handleBackEnabled = showQrScanner ||
        gatekeeperRequest != null ||
        showQuickCreate ||
        showPwgen ||
        activeScreen == AppScreen.SECRET_DETAIL ||
        activeScreen == AppScreen.SETTINGS ||
        activeScreen == AppScreen.VOID_DROP ||
        activeScreen == AppScreen.AUTOFILL_PREVIEW ||
        (activeScreen == AppScreen.ONBOARDING && vaults.isNotEmpty())

    BackHandler(enabled = handleBackEnabled) {
        when {
            showQrScanner -> showQrScanner = false
            gatekeeperRequest != null -> {
                onStopYubiKeyListening()
                gatekeeperRequest = null
            }
            showQuickCreate -> if (!quickCreateSaving) showQuickCreate = false
            showPwgen -> showPwgen = false
            activeScreen == AppScreen.ONBOARDING && vaults.isNotEmpty() -> {
                onStopYubiKeyListening()
                onboardingError = null
                activeScreen = AppScreen.VAULT_HOME
            }
            activeScreen in setOf(
                AppScreen.SECRET_DETAIL,
                AppScreen.SETTINGS,
                AppScreen.VOID_DROP,
                AppScreen.AUTOFILL_PREVIEW,
            ) -> {
                if (activeScreen == AppScreen.SECRET_DETAIL) {
                    clearDecryptedState()
                }
                activeScreen = AppScreen.VAULT_HOME
            }
        }
    }

    suspend fun refreshRealVaults(emitNotices: Boolean = true): VaultRefreshDiff {
        if (isDemoPreview) return VaultRefreshDiff(emptySet(), emptySet())
        val previousIds = entries.map { it.id }.toSet()
        val configs = vaultRepo.listVaultConfigs()
        persistedVaults.clear()
        persistedVaults.addAll(configs)
        val allEntries = mutableListOf<VaultEntryUi>()
        val uiVaults = mutableListOf<MountedVaultUi>()
        val notices = mutableListOf<String>()
        val locked = mutableSetOf<String>()
        for (cfg in configs) {
            val res = vaultRepo.loadEntries(cfg)
            allEntries.addAll(res.entries)
            uiVaults.add(cfg.toUi(res.entries.size))
            if (res.indexRequiresYubiKey) locked += cfg.id
            if (res.notice != null) notices += res.notice
        }
        vaults.clear()
        vaults.addAll(uiVaults)
        entries.clear()
        entries.addAll(allEntries)
        lockedVaultIds = locked
        if (emitNotices && notices.isNotEmpty()) {
            statusBanner = StatusBannerState(message = notices.last(), tone = StatusBannerTone.INFO)
        }
        return VaultSyncFormatter.computeEntryDiff(
            previousIds = previousIds,
            currentIds = allEntries.map { it.id }.toSet(),
        ).copy(notices = notices, lockedVaultIds = locked)
    }

    fun openVaultIndexUnlockGatekeeper(vault: PersistedVaultConfig) {
        val applet = vault.yubiKeyApplet ?: AppletKind.PIV
        val slotLabel = vault.yubiKeySlot?.let { "Slot ${"%02X".format(it)}" } ?: "Hardware Key Slot"
        fun buildIndexUnlockRunner(pinBytes: ByteArray): (YubiKeyDevice) -> Boolean = { device ->
            scope.launch(Dispatchers.Main.immediate) {
                gatekeeperRequest = gatekeeperRequest?.copy(
                    isListeningForYubiKey = true,
                    isDecrypting = true,
                    statusText = "YubiKey detected - unlocking vault index, keep holding steady...",
                    earlyTapHint = null,
                    errorText = null,
                )
                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
            }
            when (
                val unlocked = vaultRepo.unlockVaultIndexWithYubiKeyBlocking(
                    vault = vault,
                    device = device,
                    transportManager = transportManager,
                    pin = pinBytes.copyOf(),
                )
            ) {
                is VaultIndexUnlockResult.Success -> {
                    scope.launch(Dispatchers.Main.immediate) {
                        gatekeeperRequest = null
                        val diff = refreshRealVaults(emitNotices = false)
                        if (diff.addedIds.isNotEmpty()) {
                            recentlyAddedEntryIds = diff.addedIds
                        }
                        statusBanner = StatusBannerState(
                            message = "Unlocked ${vault.alias} · ${unlocked.entries.size} ${if (unlocked.entries.size == 1) "entry" else "entries"}",
                            tone = StatusBannerTone.SUCCESS,
                            autoDismissMs = 4000L,
                        )
                        view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                    }
                    true
                }
                is VaultIndexUnlockResult.Failure -> {
                    val msg = unlocked.message
                    if (isPinErrorMessage(msg)) {
                        val remaining = parseRemainingPinAttempts(msg)
                        scope.launch(Dispatchers.Main.immediate) {
                            keystore.wipeRamPinCache()
                            gatekeeperRequest = gatekeeperRequest?.copy(
                                isListeningForYubiKey = false,
                                isDecrypting = false,
                                hasCachedPin = false,
                                biometricReady = false,
                                remainingPinAttempts = remaining ?: gatekeeperRequest?.remainingPinAttempts ?: 3,
                                statusText = null,
                                errorText = msg,
                            )
                            performErrorHaptic()
                        }
                        true
                    } else {
                        val alreadyPromptsRetry = msg.contains("retry", ignoreCase = true) ||
                            msg.contains("hold steady", ignoreCase = true)
                        val friendlyMsg = if (alreadyPromptsRetry) msg else "$msg — hold steady and tap again."
                        scope.launch(Dispatchers.Main.immediate) {
                            gatekeeperRequest = gatekeeperRequest?.copy(
                                isListeningForYubiKey = true,
                                isDecrypting = false,
                                statusText = "NFC & USB-C still listening — tap again to retry.",
                                errorText = friendlyMsg,
                            )
                        }
                        false
                    }
                }
            }
        }

        fun startListeningForIndexUnlock(pinBytes: ByteArray) {
            gatekeeperDraftPin = ""
            gatekeeperRequest = gatekeeperRequest?.copy(
                isListeningForYubiKey = true,
                isDecrypting = false,
                statusText = "NFC & USB-C listening - hold your YubiKey steady against the back of your phone.",
                earlyTapHint = null,
                errorText = null,
            )
            onStartYubiKeyDecryptListening(buildIndexUnlockRunner(pinBytes))
        }

        gatekeeperDraftPin = ""
        gatekeeperDirectDecryptRunner = { pinBytes -> buildIndexUnlockRunner(pinBytes) }
        val cachedPin = keystore.getCachedPinFromRam(applet)
        gatekeeperRequest = GatekeeperRequest(
            entryTitle = vault.alias,
            entryPath = "${vault.alias} · index.age",
            applet = applet,
            vaultKindLabel = vault.kind.badge,
            slotOrFingerprint = slotLabel,
            remainingPinAttempts = 3,
            biometricReady = cachedPin != null,
            hasCachedPin = cachedPin != null,
            isListeningForYubiKey = cachedPin != null,
            waitingForFido2Touch = applet == AppletKind.FIDO2,
            onConfirm = { _ ->
                val pin = keystore.getCachedPinFromRam(applet)
                if (pin != null) {
                    startListeningForIndexUnlock(pin)
                }
            },
            onStartListening = { enteredPin, rememberInRam ->
                val pinBytes = enteredPin.toByteArray(Charsets.UTF_8)
                if (rememberInRam) {
                    keystore.cachePinInRam(applet, pinBytes)
                }
                startListeningForIndexUnlock(pinBytes)
            },
            onBackToPin = {
                onStopYubiKeyListening()
                gatekeeperRequest = gatekeeperRequest?.copy(
                    isListeningForYubiKey = false,
                    statusText = null,
                    errorText = null,
                )
            },
        )
        if (cachedPin != null) {
            startListeningForIndexUnlock(cachedPin)
        }
    }

    fun launchRefreshRealVaults() {
        if (isDemoPreview) return
        scope.launch {
            refreshRealVaults(emitNotices = true)
        }
    }

    fun performSync() {
        if (isSyncing) return
        isSyncing = true
        val targetAlias = selectedVaultId?.let { id -> vaults.firstOrNull { it.id == id }?.alias }
        statusBanner = StatusBannerState(
            message = if (targetAlias != null) "Syncing $targetAlias…" else "Syncing vaults…",
            tone = StatusBannerTone.SYNCING,
        )
        view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
        scope.launch {
            try {
                if (isDemoPreview) {
                    delay(600L)
                    statusBanner = StatusBannerState(
                        message = "Vaults up to date",
                        tone = StatusBannerTone.SUCCESS,
                        autoDismissMs = 3000L,
                    )
                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                } else {
                    val startMs = System.currentTimeMillis()
                    val summary = vaultRepo.syncVaults(selectedVaultId)
                    val diff = refreshRealVaults(emitNotices = false)
                    val remainingFloor = 400L - (System.currentTimeMillis() - startMs)
                    if (remainingFloor > 0L) delay(remainingFloor)
                    val banner = VaultSyncFormatter.formatSyncBanner(
                        summary = summary,
                        addedCount = diff.addedIds.size,
                        removedCount = diff.removedIds.size,
                        loadNotice = diff.notices.firstOrNull(),
                    )
                    if (diff.addedIds.isNotEmpty()) {
                        recentlyAddedEntryIds = diff.addedIds
                    }
                    statusBanner = banner
                    if (banner.tone == StatusBannerTone.ERROR || banner.tone == StatusBannerTone.WARNING) {
                        performErrorHaptic()
                    } else {
                        view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                        val lockedTarget = selectedVaultId
                            ?.takeIf { it in diff.lockedVaultIds }
                            ?.let { id -> persistedVaults.firstOrNull { it.id == id } }
                            ?: if (entries.isEmpty()) {
                                persistedVaults.firstOrNull { it.id in diff.lockedVaultIds }
                            } else {
                                null
                            }
                        if (lockedTarget != null && gatekeeperRequest == null) {
                            openVaultIndexUnlockGatekeeper(lockedTarget)
                        }
                    }
                }
            } finally {
                isSyncing = false
            }
        }
    }

    // Load real entries from disk on first non-demo launch.
    remember(isDemoPreview) {
        if (!isDemoPreview && persistedVaults.isNotEmpty()) {
            launchRefreshRealVaults()
        }
        Unit
    }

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
                        hardwareSshPublicKey = hardwareSshKey.ifBlank { "Unavailable on this device" },
                        githubDeviceFlowAvailable = githubDeviceFlowAvailable,
                        deviceCode = deviceCode,
                        githubStatus = githubStatus,
                        biometricSummary = biometricSummary,
                        yubiKeyDiscovery = yubiKeyDiscovery,
                        isBusy = onboardingBusy,
                        errorMessage = onboardingError,
                        canDismiss = vaults.isNotEmpty() && !isDemoPreview,
                        importedGpgKey = importedGpgKey,
                        gpgImportBusy = gpgImportBusy,
                        gpgImportMessage = gpgImportMessage,
                        isListeningForYubiKey = isDiscoveringYubiKey,
                        nfcHint = onboardingNfcHint,
                        onDismiss = {
                            onStopYubiKeyListening()
                            onboardingNfcHint = null
                            onboardingError = null
                            activeScreen = AppScreen.VAULT_HOME
                        },
                        onConnectGitHub = { remoteUrl ->
                            if (!githubDeviceFlowAvailable) {
                                githubStatus = "Copy the SSH key above and add it under Deploy Keys."
                                return@OnboardingScreen
                            }
                            val slug = extractGitHubRepoSlug(remoteUrl)
                            if (slug == null) {
                                onboardingError = "Enter a GitHub repository URL to auto-add a Deploy Key."
                                return@OnboardingScreen
                            }
                            onboardingError = null
                            scope.launch {
                                runCatching {
                                    val client = GitHubDeviceFlowClient(clientId = githubClientId)
                                    val code = client.startDeviceFlow(accountWideKey = false)
                                    deviceCode = code.userCode
                                    githubStatus = "Approve in browser to install Deploy Key."
                                    onOpenUrl(code.verificationUri)
                                    val token = client.awaitAuthorization(code)
                                    client.installDeployKeyAndDiscardToken(
                                        accessToken = token,
                                        repoFullName = slug,
                                        title = "Void Android",
                                        publicKeyOpenSsh = hardwareSshKey,
                                    )
                                    githubStatus = "Deploy Key installed and OAuth token discarded."
                                    deviceCode = null
                                }.onFailure { err ->
                                    onboardingError = err.message ?: "GitHub Device Flow failed."
                                }
                            }
                        },
                        onCopySshKey = {
                            if (hardwareSshKey.isNotBlank()) {
                                clipboardManager.copySecret("SSH Public Key", hardwareSshKey, 0)
                                githubStatus = "Public SSH key copied."
                            }
                        },
                        onOpenGitHubKeyPage = { remoteUrl ->
                            onOpenUrl(OpenSshKeyEncoder.buildGitHubKeyDeepLink(extractGitHubRepoSlug(remoteUrl)))
                        },
                        onTapYubiKeyDiscover = {
                            onboardingNfcHint = null
                            onboardingError = null
                            onStartYubiKeyDiscovery {
                                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                            }
                        },
                        onCancelYubiKeyDiscovery = {
                            onStopYubiKeyListening()
                        },
                        onFetchGpgFromGitHub = { username, expectedFp ->
                            gpgImportBusy = true
                            gpgImportMessage = null
                            scope.launch {
                                runCatching {
                                    OpenPgpKeyFetcher.fetchFromGitHub(username, expectedFp)
                                }.onSuccess { info ->
                                    importedGpgKey = info
                                    gpgImportMessage = if (info.matchesCardDecKey == false) {
                                        "Fetched key from GitHub, but fingerprint did not match YubiKey."
                                    } else {
                                        "Imported from ${info.sourceLabel}."
                                    }
                                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                }.onFailure { err ->
                                    gpgImportMessage = err.message ?: "Failed fetching key from GitHub."
                                }
                                gpgImportBusy = false
                            }
                        },
                        onFetchGpgFromKeyserver = { fingerprint ->
                            gpgImportBusy = true
                            gpgImportMessage = null
                            scope.launch {
                                runCatching {
                                    OpenPgpKeyFetcher.fetchFromKeysOpenPgpOrg(fingerprint)
                                }.onSuccess { info ->
                                    importedGpgKey = info
                                    gpgImportMessage = "Imported from keys.openpgp.org."
                                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                }.onFailure { err ->
                                    gpgImportMessage = err.message ?: "Failed fetching key from keys.openpgp.org."
                                }
                                gpgImportBusy = false
                            }
                        },
                        onFetchGpgFromCardUrl = { url, expectedFp ->
                            gpgImportBusy = true
                            gpgImportMessage = null
                            scope.launch {
                                runCatching {
                                    OpenPgpKeyFetcher.fetchFromUrl(url, expectedFp, "Card URL")
                                }.onSuccess { info ->
                                    importedGpgKey = info
                                    gpgImportMessage = if (info.matchesCardDecKey == false) {
                                        "Fetched key from Card URL, but fingerprint did not match YubiKey."
                                    } else {
                                        "Imported from YubiKey card URL."
                                    }
                                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                }.onFailure { err ->
                                    gpgImportMessage = err.message ?: "Failed fetching key from Card URL."
                                }
                                gpgImportBusy = false
                            }
                        },
                        onPickGpgKeyFile = { expectedFp ->
                            pendingGpgPickVaultId = null
                            pendingGpgPickExpectedFp = expectedFp
                            gpgFilePickerLauncher.launch(arrayOf("*/*"))
                        },
                        onPasteGpgPublicKey = { armored, expectedFp ->
                            gpgImportBusy = true
                            gpgImportMessage = null
                            scope.launch {
                                runCatching {
                                    OpenPgpKeyFetcher.validateAndNormalize(
                                        rawBytes = armored.toByteArray(Charsets.UTF_8),
                                        expectedDecFingerprintHex = expectedFp,
                                        sourceLabel = "Pasted key",
                                    )
                                }.onSuccess { info ->
                                    importedGpgKey = info
                                    gpgImportMessage = if (info.matchesCardDecKey == false) {
                                        "Imported key does not match your YubiKey DEC fingerprint."
                                    } else {
                                        "Verified pasted public GPG key (${info.primaryFingerprintHex.takeLast(8)})."
                                    }
                                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                }.onFailure { err ->
                                    gpgImportMessage = err.message ?: "Invalid armored PGP public key."
                                }
                                gpgImportBusy = false
                            }
                        },
                        onClearGpgPublicKey = {
                            importedGpgKey = null
                            gpgImportMessage = null
                        },
                        onSubmit = { sub: OnboardingSubmission ->
                            onboardingBusy = true
                            onboardingError = null
                            scope.launch {
                                val result = if (sub.isExistingRepo) {
                                    vaultRepo.cloneExistingVault(
                                        alias = sub.alias,
                                        remoteUrl = sub.remoteUrl,
                                        httpsToken = sub.httpsToken.ifBlank { null },
                                        preferredKind = sub.kind,
                                        useYubiKey = sub.useYubiKey,
                                        discovery = yubiKeyDiscovery,
                                        importedAgeIdentity = sub.importedAgeIdentity.ifBlank { null },
                                        manualGpgKeyId = sub.manualRecipientOrGpgId.ifBlank { null },
                                        importedGpgPublicKeyArmored = sub.importedGpgPublicKeyArmored.ifBlank { null },
                                    )
                                } else {
                                    vaultRepo.createNewVault(
                                        alias = sub.alias,
                                        kind = sub.kind,
                                        remoteUrl = sub.remoteUrl,
                                        httpsToken = sub.httpsToken.ifBlank { null },
                                        useYubiKey = sub.useYubiKey,
                                        discovery = yubiKeyDiscovery,
                                        manualRecipientOrGpgId = sub.manualRecipientOrGpgId.ifBlank { null },
                                        importedAgeIdentity = sub.importedAgeIdentity.ifBlank { null },
                                        importedGpgPublicKeyArmored = sub.importedGpgPublicKeyArmored.ifBlank { null },
                                    )
                                }
                                onboardingBusy = false
                                when (result) {
                                    is VaultSetupResult.Success -> {
                                        onStopYubiKeyListening()
                                        onClearDiscovery()
                                        importedGpgKey = null
                                        gpgImportMessage = null
                                        statusBanner = result.notice?.let { notice ->
                                            StatusBannerState(
                                                message = notice,
                                                tone = if (notice.contains("pending", ignoreCase = true) || notice.contains("import", ignoreCase = true)) {
                                                    StatusBannerTone.WARNING
                                                } else {
                                                    StatusBannerTone.SUCCESS
                                                },
                                                autoDismissMs = if (notice.contains("pending", ignoreCase = true) || notice.contains("import", ignoreCase = true)) null else 4500L,
                                            )
                                        }
                                        selectedVaultId = result.config.id
                                        activeScreen = AppScreen.VAULT_HOME
                                        view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                        val diff = refreshRealVaults(emitNotices = false)
                                        if (result.config.id in diff.lockedVaultIds) {
                                            val latestCfg = persistedVaults.firstOrNull { it.id == result.config.id } ?: result.config
                                            openVaultIndexUnlockGatekeeper(latestCfg)
                                        }
                                    }
                                    is VaultSetupResult.Failure -> {
                                        onboardingError = result.message
                                    }
                                }
                            }
                        },
                    )

                    AppScreen.VAULT_HOME -> VaultHomeScreen(
                        vaults = vaults,
                        selectedVaultId = selectedVaultId,
                        entries = entries,
                        searchQuery = searchQuery,
                        clipboardRemainingSec = clipboardRemaining,
                        isSyncing = isSyncing,
                        statusBanner = statusBanner,
                        onDismissBanner = { statusBanner = null },
                        onBannerClick = statusBanner
                            ?.takeIf { it.message.contains("unlock", ignoreCase = true) || (it.detail?.contains("unlock", ignoreCase = true) == true) }
                            ?.let {
                                val target = selectedVaultId
                                    ?.takeIf { id -> id in lockedVaultIds }
                                    ?.let { id -> persistedVaults.firstOrNull { it.id == id } }
                                    ?: persistedVaults.firstOrNull { it.id in lockedVaultIds }
                                target?.let { cfg -> { openVaultIndexUnlockGatekeeper(cfg) } }
                            },
                        recentlyAddedEntryIds = recentlyAddedEntryIds,
                        lockedVaults = remember(vaults.toList(), lockedVaultIds) {
                            vaults.filter { it.id in lockedVaultIds }
                        },
                        onUnlockVault = { id ->
                            persistedVaults.firstOrNull { it.id == id }?.let { cfg ->
                                openVaultIndexUnlockGatekeeper(cfg)
                            }
                        },
                        onSearchChange = { searchQuery = it },
                        onSelectVault = { selectedVaultId = it },
                        onOpenEntry = { entry ->
                            clearDecryptedState()
                            selectedEntry = entry
                            decryptedPassword = secretCache.get(entry.id)
                            decryptedMetadata = entry.metadata
                            decryptedNotes = entry.notes
                            decryptedTotpUri = entry.totpUri
                            secretDetailStatus = null
                            secretDetailError = null
                            activeScreen = AppScreen.SECRET_DETAIL
                            val expectedKind = if (entry.entryType == "file") {
                                VaultContentKind.BINARY
                            } else {
                                VaultPayloadClassifier.inferExpectedKindFromPath(entry.path)
                            }
                            if (!isDemoPreview && decryptedPassword == null) {
                                val vault = persistedVaults.firstOrNull { it.id == entry.vaultId }
                                if (vault != null && !vault.useYubiKey) {
                                    scope.launch {
                                        when (val dec = vaultRepo.decryptEntrySoftware(vault, entry)) {
                                            is VaultDecryptResult.Success -> {
                                                applyDecryptedPayload(
                                                    entry = entry,
                                                    payload = dec.payload,
                                                    autoCopyPassword = false,
                                                )
                                            }
                                            is VaultDecryptResult.NeedsYubiKey, is VaultDecryptResult.Failure -> Unit
                                        }
                                    }
                                }
                            } else if (expectedKind != VaultContentKind.PASSWORD) {
                                decryptedPassword = null
                            }
                        },
                        onInstantCreate = { domain, username, path ->
                            val generated = runCatching {
                                pwgenPassword(24u, true, true, true, false, false)
                            }.getOrDefault("vK9mP2xQ7nR4wL8zT1cF6hB3")
                            if (isDemoPreview) {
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
                                return@VaultHomeScreen
                            }
                            val targetVault = persistedVaults.firstOrNull { it.id == selectedVaultId }
                                ?: persistedVaults.firstOrNull()
                            if (targetVault == null) {
                                activeScreen = AppScreen.ONBOARDING
                                return@VaultHomeScreen
                            }
                            if (isSyncing) return@VaultHomeScreen
                            isSyncing = true
                            statusBanner = StatusBannerState(
                                message = "Creating & syncing $domain…",
                                tone = StatusBannerTone.SYNCING,
                            )
                            scope.launch {
                                try {
                                    when (val res = vaultRepo.createEntry(
                                        vault = targetVault,
                                        path = path,
                                        password = generated,
                                        metadata = mapOf("username" to username, "url" to "https://$domain"),
                                    )) {
                                        is VaultWriteResult.Success -> {
                                            clipboardManager.copySecret("Password ($domain)", generated, settings.clipboardPurgeSeconds)
                                            searchQuery = ""
                                            val diff = refreshRealVaults(emitNotices = false)
                                            if (diff.addedIds.isNotEmpty()) {
                                                recentlyAddedEntryIds = diff.addedIds
                                            }
                                            statusBanner = VaultSyncFormatter.formatWriteBanner(res.notice, "Created $path.")
                                            if (statusBanner?.tone == StatusBannerTone.WARNING) {
                                                performErrorHaptic()
                                            } else {
                                                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                            }
                                        }
                                        is VaultWriteResult.Failure -> {
                                            statusBanner = StatusBannerState(
                                                message = res.message,
                                                tone = StatusBannerTone.ERROR,
                                            )
                                            performErrorHaptic()
                                        }
                                    }
                                } finally {
                                    isSyncing = false
                                }
                            }
                        },
                        onOpenQuickCreate = { domain, user ->
                            quickCreateDomain = domain
                            quickCreateUser = user
                            quickCreateError = null
                            showQuickCreate = true
                        },
                        onOpenPwgen = { showPwgen = true },
                        onOpenVoidDrop = { activeScreen = AppScreen.VOID_DROP },
                        onOpenSettings = { activeScreen = AppScreen.SETTINGS },
                        onAddVault = {
                            onboardingError = null
                            activeScreen = AppScreen.ONBOARDING
                        },
                        onSyncAll = { performSync() },
                    )

                    AppScreen.SECRET_DETAIL -> {
                        val entry = (selectedEntry ?: entries.firstOrNull())?.copy(
                            metadata = if (decryptedMetadata.isNotEmpty()) decryptedMetadata else (selectedEntry?.metadata ?: emptyMap()),
                            notes = decryptedNotes.ifEmpty { selectedEntry?.notes.orEmpty() },
                            totpUri = decryptedTotpUri ?: selectedEntry?.totpUri,
                        )
                        if (entry == null) {
                            activeScreen = AppScreen.VAULT_HOME
                        } else {
                            SecretDetailScreen(
                                entry = entry,
                                decryptedPassword = decryptedPassword,
                                decryptedPayload = decryptedPayload,
                                statusMessage = secretDetailStatus,
                                errorMessage = secretDetailError,
                                onBack = {
                                    clearDecryptedState()
                                    activeScreen = AppScreen.VAULT_HOME
                                },
                                onUnlockWithYubiKey = {
                                    secretDetailError = null
                                    secretDetailStatus = null
                                    val vault = persistedVaults.firstOrNull { it.id == entry.vaultId }
                                    if (!isDemoPreview && vault != null && vault.kind == VaultKindUi.GOPASS_GPG && !vaultRepo.hasGpgPublicKey(vault)) {
                                        secretDetailError = "No OpenPGP public key imported for this vault. Open Settings -> Import GPG Key first."
                                        return@SecretDetailScreen
                                    }
                                    if (!isDemoPreview && vault != null && !vault.useYubiKey) {
                                        scope.launch {
                                            when (val dec = vaultRepo.decryptEntrySoftware(vault, entry)) {
                                                is VaultDecryptResult.Success -> {
                                                    applyDecryptedPayload(
                                                        entry = entry,
                                                        payload = dec.payload,
                                                        autoCopyPassword = dec.payload.isPassword,
                                                    )
                                                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                                }
                                                is VaultDecryptResult.Failure -> {
                                                    secretDetailError = dec.message
                                                }
                                                is VaultDecryptResult.NeedsYubiKey -> {
                                                    secretDetailError = dec.detail
                                                }
                                            }
                                        }
                                        return@SecretDetailScreen
                                    }

                                    fun buildEntryDecryptRunner(pinBytes: ByteArray): (YubiKeyDevice) -> Boolean = { device ->
                                        if (isDemoPreview || vault == null) {
                                            scope.launch(Dispatchers.Main.immediate) {
                                                val pw = entry.secretPreview ?: "decrypted-in-ram"
                                                applyDecryptedPayload(
                                                    entry = entry,
                                                    payload = DecryptedVaultPayload(
                                                        kind = VaultContentKind.PASSWORD,
                                                        filename = entry.title,
                                                        mimeType = "text/plain",
                                                        byteSize = pw.length.toLong(),
                                                        password = pw,
                                                    ),
                                                    autoCopyPassword = true,
                                                )
                                                gatekeeperRequest = null
                                                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                            }
                                            true
                                        } else {
                                            scope.launch(Dispatchers.Main.immediate) {
                                                gatekeeperRequest = gatekeeperRequest?.copy(
                                                    isListeningForYubiKey = true,
                                                    isDecrypting = true,
                                                    statusText = "YubiKey detected - decrypting, keep holding steady...",
                                                    earlyTapHint = null,
                                                    errorText = null,
                                                )
                                                view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                                            }
                                            // Execute synchronously on YubiKit's active NFC worker thread while IsoDep is alive.
                                            when (val dec = vaultRepo.decryptEntryWithYubiKeyBlocking(vault, entry, device, transportManager, pinBytes.copyOf())) {
                                                is VaultDecryptResult.Success -> {
                                                    scope.launch(Dispatchers.Main.immediate) {
                                                        applyDecryptedPayload(
                                                            entry = entry,
                                                            payload = dec.payload,
                                                            autoCopyPassword = dec.payload.isPassword,
                                                        )
                                                        gatekeeperRequest = null
                                                        view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                                    }
                                                    true
                                                }
                                                is VaultDecryptResult.Failure -> {
                                                    val msg = dec.message
                                                    if (isPinErrorMessage(msg)) {
                                                        val remaining = parseRemainingPinAttempts(msg)
                                                        scope.launch(Dispatchers.Main.immediate) {
                                                            keystore.wipeRamPinCache()
                                                            gatekeeperRequest = gatekeeperRequest?.copy(
                                                                isListeningForYubiKey = false,
                                                                isDecrypting = false,
                                                                hasCachedPin = false,
                                                                biometricReady = false,
                                                                remainingPinAttempts = remaining ?: gatekeeperRequest?.remainingPinAttempts ?: 3,
                                                                statusText = null,
                                                                errorText = msg,
                                                            )
                                                            performErrorHaptic()
                                                        }
                                                        true
                                                    } else {
                                                        val alreadyPromptsRetry = msg.contains("retry", ignoreCase = true) ||
                                                            msg.contains("hold steady", ignoreCase = true)
                                                        val friendlyMsg = if (alreadyPromptsRetry) msg else "$msg — hold steady and tap again."
                                                        scope.launch(Dispatchers.Main.immediate) {
                                                            gatekeeperRequest = gatekeeperRequest?.copy(
                                                                isListeningForYubiKey = true,
                                                                isDecrypting = false,
                                                                statusText = "NFC & USB-C still listening — tap again to retry.",
                                                                errorText = friendlyMsg,
                                                            )
                                                        }
                                                        false
                                                    }
                                                }
                                                is VaultDecryptResult.NeedsYubiKey -> {
                                                    scope.launch(Dispatchers.Main.immediate) {
                                                        gatekeeperRequest = gatekeeperRequest?.copy(
                                                            isListeningForYubiKey = true,
                                                            isDecrypting = false,
                                                            errorText = dec.detail,
                                                        )
                                                    }
                                                    false
                                                }
                                            }
                                        }
                                    }

                                    fun startListeningForEntryDecrypt(pinBytes: ByteArray, retryError: String? = null) {
                                        gatekeeperDraftPin = ""
                                        gatekeeperRequest = gatekeeperRequest?.copy(
                                            isListeningForYubiKey = true,
                                            isDecrypting = false,
                                            statusText = "NFC & USB-C listening - hold your YubiKey steady against the back of your phone.",
                                            earlyTapHint = null,
                                            errorText = retryError,
                                        )
                                        onStartYubiKeyDecryptListening(buildEntryDecryptRunner(pinBytes))
                                    }

                                    gatekeeperDraftPin = ""
                                    gatekeeperDirectDecryptRunner = { pinBytes -> buildEntryDecryptRunner(pinBytes) }
                                    val cachedPin = keystore.getCachedPinFromRam(entry.requiredApplet)
                                    gatekeeperRequest = GatekeeperRequest(
                                        entryTitle = entry.title,
                                        entryPath = entry.path,
                                        applet = entry.requiredApplet,
                                        vaultKindLabel = vaults.firstOrNull { it.id == entry.vaultId }?.kind?.badge ?: "void-native",
                                        slotOrFingerprint = entry.metadata["recipient"] ?: entry.metadata["card"] ?: "Hardware Key Slot",
                                        remainingPinAttempts = 3,
                                        biometricReady = cachedPin != null,
                                        hasCachedPin = cachedPin != null,
                                        isListeningForYubiKey = cachedPin != null,
                                        waitingForFido2Touch = entry.requiredApplet == AppletKind.FIDO2,
                                        onConfirm = { _ ->
                                            val pin = keystore.getCachedPinFromRam(entry.requiredApplet)
                                            if (pin != null) {
                                                startListeningForEntryDecrypt(pin)
                                            }
                                        },
                                        onStartListening = { enteredPin, rememberInRam ->
                                            val pinBytes = enteredPin.toByteArray(Charsets.UTF_8)
                                            if (rememberInRam) {
                                                keystore.cachePinInRam(entry.requiredApplet, pinBytes)
                                            }
                                            startListeningForEntryDecrypt(pinBytes)
                                        },
                                        onBackToPin = {
                                            onStopYubiKeyListening()
                                            gatekeeperRequest = gatekeeperRequest?.copy(
                                                isListeningForYubiKey = false,
                                                statusText = null,
                                                errorText = null,
                                            )
                                        },
                                    )
                                    if (cachedPin != null) {
                                        startListeningForEntryDecrypt(cachedPin)
                                    }
                                },
                                onCopy = { label, value ->
                                    clipboardManager.copySecret(label, value, settings.clipboardPurgeSeconds)
                                    view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                                },
                                onEdit = {
                                    quickCreateDomain = entry.title
                                    quickCreateUser = entry.username.orEmpty()
                                    quickCreateError = null
                                    showQuickCreate = true
                                },
                                onDelete = {
                                    if (isDemoPreview) {
                                        entries.removeAll { it.id == entry.id }
                                        clearDecryptedState()
                                        secretCache.wipeAll()
                                        activeScreen = AppScreen.VAULT_HOME
                                    } else {
                                        val vault = persistedVaults.firstOrNull { it.id == entry.vaultId }
                                        if (vault != null) {
                                            scope.launch {
                                                when (val res = vaultRepo.deleteEntry(vault, entry)) {
                                                    is VaultWriteResult.Success -> {
                                                        statusBanner = VaultSyncFormatter.formatWriteBanner(res.notice, "Deleted ${entry.path}.")
                                                        clearDecryptedState()
                                                        secretCache.wipeAll()
                                                        refreshRealVaults(emitNotices = false)
                                                        activeScreen = AppScreen.VAULT_HOME
                                                    }
                                                    is VaultWriteResult.Failure -> {
                                                        statusBanner = StatusBannerState(
                                                            message = res.message,
                                                            tone = StatusBannerTone.ERROR,
                                                        )
                                                        performErrorHaptic()
                                                    }
                                                }
                                            }
                                        }
                                    }
                                },
                                onOpenAttachment = {
                                    statusBanner = StatusBannerState(
                                        message = "No decrypted attachment loaded for this entry.",
                                        tone = StatusBannerTone.INFO,
                                        autoDismissMs = 4000L,
                                    )
                                    activeScreen = AppScreen.VAULT_HOME
                                },
                                fixedTotpUnixSeconds = fixedDemoTotpTs,
                            )
                        }
                    }

                    AppScreen.VOID_DROP -> VoidDropScreen(
                        scannedDrop = scannedDrop,
                        dropError = dropError,
                        onBack = { activeScreen = AppScreen.VAULT_HOME },
                        onScanDesktopQr = {
                            dropError = null
                            showQrScanner = true
                        },
                        onSubmitDropLink = { raw ->
                            val parsed = VoidDropCrypto.parseDropUrl(raw)
                            if (parsed == null) {
                                dropError = "Invalid Void Drop link. Scan the QR code or paste a drop.html#s=...&k=... URL."
                                scannedDrop = null
                            } else {
                                dropError = null
                                scannedDrop = parsed
                                onOpenUrl(parsed.url)
                            }
                        },
                        onOpenDropUrl = { url -> onOpenUrl(url) },
                        onCopyText = { label, value ->
                            clipboardManager.copySecret(label, value, settings.clipboardPurgeSeconds)
                            view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                        },
                        onShareText = { text ->
                            runCatching {
                                val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_TEXT, text)
                                }
                                view.context.startActivity(Intent.createChooser(sendIntent, "Share Void Drop Link"))
                            }
                        },
                    )

                    AppScreen.AUTOFILL_PREVIEW -> AutofillInlinePreviewScreen(
                        onBack = { activeScreen = AppScreen.VAULT_HOME },
                    )

                    AppScreen.SETTINGS -> SettingsScreen(
                        settings = settings,
                        themeMode = themeMode,
                        mountedVaults = vaults,
                        hardwareSshPublicKey = hardwareSshKey,
                        onBack = { activeScreen = AppScreen.VAULT_HOME },
                        onUpdateSettings = { next ->
                            settings = next
                            onToggleFlagSecure(next.flagSecureEnabled)
                        },
                        onCycleTheme = {
                            val all = VoidThemeMode.entries
                            themeMode = all[(all.indexOf(themeMode) + 1) % all.size]
                        },
                        onAddVault = {
                            onboardingError = null
                            activeScreen = AppScreen.ONBOARDING
                        },
                        onRemoveVault = { id ->
                            if (!isDemoPreview) {
                                vaultRepo.removeVault(id)
                                if (selectedVaultId == id) selectedVaultId = null
                                launchRefreshRealVaults()
                                if (!vaultRepo.hasConfiguredVaults()) {
                                    activeScreen = AppScreen.ONBOARDING
                                }
                            }
                        },
                        onImportGpgKeyForVault = { id ->
                            if (!isDemoPreview) {
                                val cfg = persistedVaults.firstOrNull { it.id == id }
                                pendingGpgPickVaultId = id
                                pendingGpgPickExpectedFp = cfg?.gpgKeyId
                                gpgFilePickerLauncher.launch(arrayOf("*/*"))
                            }
                        },
                        onCopySshKey = {
                            if (hardwareSshKey.isNotBlank()) {
                                clipboardManager.copySecret("SSH Public Key", hardwareSshKey, 0)
                            }
                        },
                    )
                }

                // Glassmorphic Void NFC Gatekeeper Overlay
                gatekeeperRequest?.let { req ->
                    ModalScrimOverlay(
                        onDismiss = {
                            onStopYubiKeyListening()
                            gatekeeperRequest = null
                        },
                    ) {
                        NfcGatekeeperSheetContent(
                            request = req,
                            pinValue = gatekeeperDraftPin,
                            onPinValueChange = { next ->
                                gatekeeperDraftPin = next
                                if (gatekeeperRequest?.earlyTapHint != null) {
                                    gatekeeperRequest = gatekeeperRequest?.copy(earlyTapHint = null)
                                }
                            },
                            rememberInRamValue = gatekeeperRememberPin,
                            onRememberInRamChange = { gatekeeperRememberPin = it },
                            onBiometricUnlock = {
                                req.onConfirm(null)
                                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                            },
                            onCancel = {
                                onStopYubiKeyListening()
                                gatekeeperRequest = null
                            },
                        )
                    }
                }

                // Quick Create Overlay
                if (showQuickCreate) {
                    ModalScrimOverlay(
                        onDismiss = {
                            if (!quickCreateSaving) {
                                quickCreateError = null
                                showQuickCreate = false
                            }
                        },
                    ) {
                        QuickCreateSheetContent(
                            initialDomain = quickCreateDomain,
                            initialUsername = quickCreateUser,
                            existingPaths = entries.map { it.path }.toSet(),
                            isSaving = quickCreateSaving,
                            errorMessage = quickCreateError,
                            onSave = { path, pw, meta ->
                                if (quickCreateSaving) return@QuickCreateSheetContent
                                if (isDemoPreview) {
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
                                    recentlyAddedEntryIds = setOf(newEntry.id)
                                    secretCache.put(newEntry.id, pw)
                                    clipboardManager.copySecret("Password", pw, settings.clipboardPurgeSeconds)
                                    statusBanner = StatusBannerState(
                                        message = "Saved & synced.",
                                        tone = StatusBannerTone.SUCCESS,
                                        autoDismissMs = 4000L,
                                    )
                                    quickCreateError = null
                                    showQuickCreate = false
                                    return@QuickCreateSheetContent
                                }
                                val targetVault = persistedVaults.firstOrNull { it.id == selectedVaultId }
                                    ?: persistedVaults.firstOrNull()
                                if (targetVault == null) {
                                    quickCreateError = null
                                    showQuickCreate = false
                                    activeScreen = AppScreen.ONBOARDING
                                    return@QuickCreateSheetContent
                                }
                                quickCreateSaving = true
                                quickCreateError = null
                                scope.launch {
                                    try {
                                        when (val res = vaultRepo.createEntry(targetVault, path, pw, meta)) {
                                            is VaultWriteResult.Success -> {
                                                clipboardManager.copySecret("Password", pw, settings.clipboardPurgeSeconds)
                                                val diff = refreshRealVaults(emitNotices = false)
                                                if (diff.addedIds.isNotEmpty()) {
                                                    recentlyAddedEntryIds = diff.addedIds
                                                }
                                                val banner = VaultSyncFormatter.formatWriteBanner(res.notice, "Saved $path.")
                                                statusBanner = banner
                                                quickCreateError = null
                                                showQuickCreate = false
                                                if (banner.tone == StatusBannerTone.WARNING) {
                                                    performErrorHaptic()
                                                } else {
                                                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                                }
                                            }
                                            is VaultWriteResult.Failure -> {
                                                quickCreateError = res.message
                                                performErrorHaptic()
                                            }
                                        }
                                    } finally {
                                        quickCreateSaving = false
                                    }
                                }
                            },
                            onDismiss = {
                                if (!quickCreateSaving) {
                                    quickCreateError = null
                                    showQuickCreate = false
                                }
                            },
                        )
                    }
                }

                // Password Generator Overlay
                if (showPwgen) {
                    ModalScrimOverlay(onDismiss = { showPwgen = false }) {
                        PwgenSheetContent(
                            onCopy = { pw ->
                                clipboardManager.copySecret("Generated Password", pw, settings.clipboardPurgeSeconds)
                            },
                            onDismiss = { showPwgen = false },
                        )
                    }
                }

                // Full-screen CameraX + ZXing QR Scanner Overlay
                if (showQrScanner) {
                    QrScannerOverlay(
                        title = "Scan Desktop Drop QR",
                        onQrScanned = { raw ->
                            showQrScanner = false
                            val parsed = VoidDropCrypto.parseDropUrl(raw)
                            if (parsed == null) {
                                dropError = "Scanned QR is not a valid Void Drop link."
                                scannedDrop = null
                            } else {
                                dropError = null
                                scannedDrop = parsed
                                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                                onOpenUrl(parsed.url)
                            }
                        },
                        onClose = { showQrScanner = false },
                    )
                }
            }
        }
    }
}

@Composable
private fun ModalScrimOverlay(
    onDismiss: () -> Unit,
    content: @Composable () -> Unit,
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xA608070D))
            .imePadding()
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = onDismiss,
            ),
        contentAlignment = Alignment.BottomCenter,
    ) {
        Box(
            modifier = Modifier.clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = {},
            ),
        ) {
            content()
        }
    }
}
