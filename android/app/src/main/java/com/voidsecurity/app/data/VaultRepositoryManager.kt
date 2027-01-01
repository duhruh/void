package com.voidsecurity.app.data

import android.content.Context
import android.content.SharedPreferences
import com.voidsecurity.core.hardware.AndroidHardwareTransport
import com.voidsecurity.core.hardware.AppletKind
import com.voidsecurity.core.hardware.BiometricVaultKeystore
import com.voidsecurity.core.hardware.KeystoreSealResult
import com.voidsecurity.core.hardware.YubiKeyDiscoveryResult
import com.voidsecurity.core.hardware.YubiKeyTransportManager
import com.voidsecurity.app.media.DecryptedVaultPayload
import com.voidsecurity.app.media.ParsedPasswordEntry
import com.voidsecurity.app.media.VaultContentKind
import com.voidsecurity.app.media.VaultPayloadClassifier
import com.voidsecurity.core.sync.GitSyncOutcome
import com.voidsecurity.core.sync.VaultGitRepository
import com.voidsecurity.feature.autofill.AutofillCandidate
import com.yubico.yubikit.core.YubiKeyDevice
import java.io.File
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uniffi.void_core.FfiPivIdentity
import uniffi.void_core.FfiSecret
import uniffi.void_core.FfiVaultEntry
import uniffi.void_core.VaultKind
import uniffi.void_core.decodeAgeEntry
import uniffi.void_core.decryptAgeHardware
import uniffi.void_core.decryptAgeSoftware
import uniffi.void_core.deleteVoidNativeEntrySoftware
import uniffi.void_core.detectVault
import uniffi.void_core.encryptAgePiv
import uniffi.void_core.encryptAgeSoftware
import uniffi.void_core.extractTagpqMlkemPubkey
import uniffi.void_core.generateAgePqKeypair
import uniffi.void_core.listVaultEntries
import uniffi.void_core.openpgpDecryptMessageWithCard
import uniffi.void_core.openpgpEncryptToPublicKeys
import uniffi.void_core.openpgpInspectPublicKey
import uniffi.void_core.parseSecretText
import uniffi.void_core.parseVoidNativeIndex
import uniffi.void_core.readVaultRecipients
import uniffi.void_core.serializeSecretText
import uniffi.void_core.upsertVoidNativeEntrySoftware

@Serializable
data class PersistedVaultConfig(
    val id: String,
    val alias: String,
    val kind: VaultKindUi,
    val localPath: String,
    val remoteUrl: String = "",
    val useYubiKey: Boolean = false,
    val yubiKeyApplet: AppletKind? = null,
    val yubiKeySlot: Int? = null,
    val yubiKeySerial: Long? = null,
    val yubiKeyTagB64: String? = null,
    val yubiKeyPubKeySec1Hex: String? = null,
    val yubiKeyMlKem768PubKeyHex: String? = null,
    val gpgKeyId: String? = null,
    val publicRecipients: List<String> = emptyList(),
    val useHttpsToken: Boolean = false,
) {
    fun toUi(entryCount: Int): MountedVaultUi = MountedVaultUi(
        id = id,
        alias = alias,
        kind = kind,
        localPath = localPath,
        remoteUrl = remoteUrl,
        entryCount = entryCount,
        isPostQuantum = kind != VaultKindUi.GOPASS_GPG,
        indexSealedInStrongBox = true,
    )
}

@Serializable
private data class VoidNativeRecipientHeaderJson(
    val id: String,
    val kind: String,
    val isPostQuantum: Boolean,
    val isHardwareBacked: Boolean,
)

@Serializable
private data class VoidNativeHeaderJson(
    val format: String = "void-native",
    val version: Int = 1,
    val cryptoSuite: String,
    val recipients: List<VoidNativeRecipientHeaderJson>,
    val createdAt: Long,
)

@Serializable
private data class VoidNativeEmptyIndexJson(
    val version: Int = 1,
    val updatedAt: Long,
    val entries: Map<String, String> = emptyMap(),
    val tombstones: Map<String, String> = emptyMap(),
)

/**
 * Pure helper determining the initial screen at startup.
 * Production builds always route first-time users (no configured vaults) to [AppScreen.ONBOARDING],
 * even if a demo intent extra is supplied.
 */
fun resolveInitialScreen(
    hasVaults: Boolean,
    isDebugBuild: Boolean,
    demoScreen: String?,
): AppScreen {
    if (isDebugBuild && !demoScreen.isNullOrBlank()) {
        return when (demoScreen) {
            "git-onboarding" -> AppScreen.ONBOARDING
            "secret-detail" -> AppScreen.SECRET_DETAIL
            "void-drop" -> AppScreen.VOID_DROP
            "autofill-inline" -> AppScreen.AUTOFILL_PREVIEW
            "settings" -> AppScreen.SETTINGS
            else -> AppScreen.VAULT_HOME
        }
    }
    if (!hasVaults) return AppScreen.ONBOARDING
    return AppScreen.VAULT_HOME
}

/**
 * Lightweight persisted registry of configured vaults backed by SharedPreferences JSON.
 */
class VaultConfigStore(private val prefs: SharedPreferences) {
    private val json = Json { ignoreUnknownKeys = true }

    fun listVaultConfigs(): List<PersistedVaultConfig> {
        val raw = prefs.getString(KEY_MOUNTED_VAULTS, null) ?: return emptyList()
        return runCatching { decodeVaultList(raw) }.getOrDefault(emptyList())
    }

    fun saveVaultConfig(config: PersistedVaultConfig) {
        val current = listVaultConfigs().filterNot { it.id == config.id } + config
        prefs.edit().putString(KEY_MOUNTED_VAULTS, encodeVaultList(current)).apply()
    }

    fun removeVaultConfig(id: String) {
        val current = listVaultConfigs().filterNot { it.id == id }
        prefs.edit().putString(KEY_MOUNTED_VAULTS, encodeVaultList(current)).apply()
    }

    fun hasConfiguredVaults(): Boolean = listVaultConfigs().isNotEmpty()

    companion object {
        const val PREFS_NAME = "void_vault_registry"
        const val KEY_MOUNTED_VAULTS = "mounted_vaults_v1"
        private val codec = Json { ignoreUnknownKeys = true }

        fun encodeVaultList(list: List<PersistedVaultConfig>): String = codec.encodeToString(list)
        fun decodeVaultList(raw: String): List<PersistedVaultConfig> = codec.decodeFromString(raw)
    }
}

sealed interface VaultSetupResult {
    data class Success(
        val config: PersistedVaultConfig,
        val entries: List<VaultEntryUi>,
        val notice: String? = null,
    ) : VaultSetupResult

    data class Failure(val message: String) : VaultSetupResult
}

data class VaultLoadResult(
    val entries: List<VaultEntryUi>,
    val indexRequiresYubiKey: Boolean = false,
    val notice: String? = null,
)

sealed interface VaultWriteResult {
    data class Success(
        val entries: List<VaultEntryUi>,
        val notice: String? = null,
    ) : VaultWriteResult

    data class Failure(val message: String) : VaultWriteResult
}

sealed interface VaultDecryptResult {
    data class Success(
        val payload: DecryptedVaultPayload,
    ) : VaultDecryptResult {
        val password: String get() = payload.password
        val metadata: Map<String, String> get() = payload.metadata
        val notes: String get() = payload.notes
        val totpUri: String? get() = payload.totpUri
    }

    data class NeedsYubiKey(val applet: AppletKind, val detail: String) : VaultDecryptResult
    data class Failure(val message: String) : VaultDecryptResult
}

sealed interface VaultIndexUnlockResult {
    data class Success(val entries: List<VaultEntryUi>) : VaultIndexUnlockResult
    data class Failure(val message: String) : VaultIndexUnlockResult
}

/**
 * Manages real on-disk vaults (`void-native`, `age`+Git, and `gopass`/OpenPGP),
 * hardware/software key storage, encryption/decryption, and JGit synchronization.
 */
class VaultRepositoryManager(
    private val context: Context,
    private val keystore: BiometricVaultKeystore,
    private val gitRepo: VaultGitRepository,
) {
    private val configStore = VaultConfigStore(
        context.getSharedPreferences(VaultConfigStore.PREFS_NAME, Context.MODE_PRIVATE),
    )
    private val json = Json { ignoreUnknownKeys = true; prettyPrint = true }

    private val cachedIndexJson = mutableMapOf<String, String>()
    private val deviceId: String by lazy {
        val prefs = context.getSharedPreferences(VaultConfigStore.PREFS_NAME, Context.MODE_PRIVATE)
        prefs.getString("device_id", null) ?: UUID.randomUUID().toString().also {
            prefs.edit().putString("device_id", it).apply()
        }
    }

    fun listVaultConfigs(): List<PersistedVaultConfig> = configStore.listVaultConfigs()
    fun hasConfiguredVaults(): Boolean = configStore.hasConfiguredVaults()

    fun getVaultRootDir(vaultId: String): File =
        File(File(context.filesDir, "vaults"), vaultId)

    suspend fun createNewVault(
        alias: String,
        kind: VaultKindUi,
        remoteUrl: String,
        httpsToken: String?,
        useYubiKey: Boolean,
        discovery: YubiKeyDiscoveryResult?,
        manualRecipientOrGpgId: String?,
        importedAgeIdentity: String?,
        importedGpgPublicKeyArmored: String? = null,
    ): VaultSetupResult = withContext(Dispatchers.IO) {
        val cleanAlias = alias.trim().ifBlank { "Personal" }
        val vaultId = "v-${UUID.randomUUID().toString().take(8)}"
        val repoDir = getVaultRootDir(vaultId)
        val trimmedRemote = remoteUrl.trim()

        try {
            gitRepo.initRepository(repoDir, trimmedRemote.ifBlank { null })

            if (!httpsToken.isNullOrBlank()) {
                sealSecret(httpsTokenSlot(vaultId), httpsToken.toByteArray(Charsets.UTF_8))
            }

            var selectedApplet: AppletKind? = null
            var pivSlotByte: Int? = null
            var pivSerial: Long? = null
            var pivTagB64: String? = null
            var pivPubHex: String? = null
            var pivMlKemHex: String? = null
            var gpgKeyId: String? = null
            val recipients = mutableListOf<String>()

            if (kind == VaultKindUi.GOPASS_GPG) {
                val discoveredFp = discovery?.openPgp?.decFingerprintHex
                val inspectedKey = importedGpgPublicKeyArmored
                    ?.trim()
                    ?.takeIf { it.isNotBlank() }
                    ?.let { armored ->
                        runCatching { openpgpInspectPublicKey(armored.toByteArray(Charsets.UTF_8)) }.getOrNull()
                    }
                val chosen = discoveredFp?.takeIf { useYubiKey }
                    ?: manualRecipientOrGpgId?.trim()?.takeIf { it.isNotBlank() }
                    ?: inspectedKey?.encryptionSubkeyFingerprints?.firstOrNull()
                    ?: inspectedKey?.primaryFingerprintHex
                    ?: ""
                if (chosen.isBlank()) {
                    repoDir.deleteRecursively()
                    return@withContext VaultSetupResult.Failure(
                        "Enter a GPG Key ID/fingerprint, import a public GPG key, or tap a YubiKey with OpenPGP configured.",
                    )
                }
                gpgKeyId = chosen
                selectedApplet = if (useYubiKey) AppletKind.OPENPGP else null
                File(repoDir, ".gpg-id").writeText("$chosen\n")
                if (!importedGpgPublicKeyArmored.isNullOrBlank()) {
                    persistLocalGpgPublicKey(repoDir, importedGpgPublicKeyArmored)
                }
            } else {
                val manualRecipient = manualRecipientOrGpgId?.trim().orEmpty()
                if (useYubiKey) {
                    val slot = discovery?.pivSlots?.firstOrNull()
                    if (slot != null) {
                        selectedApplet = AppletKind.PIV
                        pivSlotByte = slot.slotByte
                        pivSerial = slot.serial
                        pivTagB64 = slot.recipientTagB64
                        pivPubHex = slot.publicKeySec1Hex
                        pivMlKemHex = slot.mlkem768PubKeyHex
                        recipients += "piv-p256:${slot.recipientTagB64}"
                    } else if (manualRecipient.isNotBlank()) {
                        selectedApplet = AppletKind.PIV
                        recipients += manualRecipient
                    } else {
                        repoDir.deleteRecursively()
                        return@withContext VaultSetupResult.Failure(
                            "Tap a YubiKey with an age PIV slot (82-95) or enter an age recipient.",
                        )
                    }
                } else {
                    val cleanImport = importedAgeIdentity?.trim().orEmpty()
                    if (cleanImport.isNotBlank()) {
                        sealSecret(ageIdentitySlot(vaultId), cleanImport.toByteArray(Charsets.UTF_8))
                        if (manualRecipient.isNotBlank()) {
                            recipients += manualRecipient
                        } else {
                            val kp = generateAgePqKeypair()
                            sealSecret(ageIdentitySlot(vaultId), kp.secretKey.toByteArray(Charsets.UTF_8))
                            recipients += kp.publicKey
                        }
                    } else {
                        val kp = generateAgePqKeypair()
                        sealSecret(ageIdentitySlot(vaultId), kp.secretKey.toByteArray(Charsets.UTF_8))
                        recipients += kp.publicKey
                    }
                    if (manualRecipient.isNotBlank() && !recipients.contains(manualRecipient)) {
                        recipients += manualRecipient
                    }
                }

                when (kind) {
                    VaultKindUi.VOID_NATIVE -> {
                        File(repoDir, "entries").mkdirs()
                        val nowMs = System.currentTimeMillis()
                        val hasSoftwareRecipient = recipients.any { it.startsWith("age1") }
                        val header = VoidNativeHeaderJson(
                            cryptoSuite = if (hasSoftwareRecipient && recipients.any { it.startsWith("age1pq1") }) {
                                "mlkem768x25519"
                            } else {
                                "piv-p256"
                            },
                            recipients = recipients.map { r ->
                                VoidNativeRecipientHeaderJson(
                                    id = r,
                                    kind = if (r.startsWith("piv-p256:")) "piv-p256" else if (r.startsWith("age1pq1")) "pq" else "x25519",
                                    isPostQuantum = r.startsWith("age1pq1"),
                                    isHardwareBacked = r.startsWith("piv-p256:") || r.startsWith("age1yubikey1"),
                                )
                            },
                            createdAt = nowMs,
                        )
                        File(repoDir, "vault.json").writeText(json.encodeToString(header))
                        val emptyIndexJson = json.encodeToString(VoidNativeEmptyIndexJson(updatedAt = nowMs))
                        val indexBytes = emptyIndexJson.toByteArray(Charsets.UTF_8)
                        val indexCt = if (pivPubHex != null && !hasSoftwareRecipient) {
                            encryptAgePiv(indexBytes, hexToBytes(pivPubHex))
                        } else {
                            val ageRecipients = recipients.filter { !it.startsWith("piv-p256:") }
                            if (ageRecipients.isEmpty()) {
                                repoDir.deleteRecursively()
                                return@withContext VaultSetupResult.Failure(
                                    "Could not encrypt initial index without a supported recipient key.",
                                )
                            }
                            encryptAgeSoftware(indexBytes, ageRecipients)
                        }
                        File(repoDir, "index.age").writeBytes(indexCt)
                        cachedIndexJson[vaultId] = emptyIndexJson
                    }
                    VaultKindUi.AGE_GIT -> {
                        File(repoDir, ".age-recipients").writeText(recipients.joinToString("\n") + "\n")
                    }
                    VaultKindUi.GOPASS_GPG -> Unit
                }
            }

            val commitMsg = if (kind == VaultKindUi.VOID_NATIVE) "void: init vault" else "Initialize Void vault"
            gitRepo.commitAll(repoDir, commitMsg)

            var notice: String? = null
            if (trimmedRemote.isNotBlank()) {
                notice = when (val sync = gitRepo.pullAndPush(repoDir, httpsToken?.ifBlank { null })) {
                    is GitSyncOutcome.Synced -> "Vault initialized and pushed to remote."
                    is GitSyncOutcome.UpToDate -> "Vault initialized locally."
                    is GitSyncOutcome.Conflict -> sync.message
                    is GitSyncOutcome.Error -> "Vault created locally. Remote push pending: ${sync.message}"
                }
            }

            val config = PersistedVaultConfig(
                id = vaultId,
                alias = cleanAlias,
                kind = kind,
                localPath = repoDir.absolutePath,
                remoteUrl = trimmedRemote,
                useYubiKey = useYubiKey,
                yubiKeyApplet = selectedApplet,
                yubiKeySlot = pivSlotByte,
                yubiKeySerial = pivSerial,
                yubiKeyTagB64 = pivTagB64,
                yubiKeyPubKeySec1Hex = pivPubHex,
                yubiKeyMlKem768PubKeyHex = pivMlKemHex,
                gpgKeyId = gpgKeyId,
                publicRecipients = recipients,
                useHttpsToken = !httpsToken.isNullOrBlank(),
            )
            configStore.saveVaultConfig(config)
            VaultSetupResult.Success(config = config, entries = emptyList(), notice = notice)
        } catch (e: Exception) {
            repoDir.deleteRecursively()
            VaultSetupResult.Failure(VaultGitRepository.formatGitError(e))
        }
    }

    suspend fun cloneExistingVault(
        alias: String,
        remoteUrl: String,
        httpsToken: String?,
        preferredKind: VaultKindUi,
        useYubiKey: Boolean,
        discovery: YubiKeyDiscoveryResult?,
        importedAgeIdentity: String?,
        manualGpgKeyId: String?,
        importedGpgPublicKeyArmored: String? = null,
    ): VaultSetupResult = withContext(Dispatchers.IO) {
        val trimmedRemote = remoteUrl.trim()
        if (trimmedRemote.isBlank()) {
            return@withContext VaultSetupResult.Failure("Enter a Git repository URL to clone.")
        }
        val cleanAlias = alias.trim().ifBlank {
            trimmedRemote.substringAfterLast('/').removeSuffix(".git").ifBlank { "Vault" }
        }
        val vaultId = "v-${UUID.randomUUID().toString().take(8)}"
        val repoDir = getVaultRootDir(vaultId)

        try {
            gitRepo.cloneRepository(trimmedRemote, repoDir, httpsToken?.ifBlank { null })

            if (!httpsToken.isNullOrBlank()) {
                sealSecret(httpsTokenSlot(vaultId), httpsToken.toByteArray(Charsets.UTF_8))
            }
            if (!importedAgeIdentity.isNullOrBlank()) {
                sealSecret(ageIdentitySlot(vaultId), importedAgeIdentity.trim().toByteArray(Charsets.UTF_8))
            }

            val detectedKind = when (detectVault(repoDir.absolutePath)) {
                VaultKind.VOID_NATIVE -> VaultKindUi.VOID_NATIVE
                VaultKind.AGE_GIT -> VaultKindUi.AGE_GIT
                VaultKind.GOPASS_GPG -> VaultKindUi.GOPASS_GPG
                null -> preferredKind
            }
            val recipients = runCatching {
                readVaultRecipients(repoDir.absolutePath, detectedKind.toFfiKind(), null)
            }.getOrDefault(emptyList())

            val inspectedGpg = importedGpgPublicKeyArmored
                ?.trim()
                ?.takeIf { it.isNotBlank() }
                ?.let { armored ->
                    runCatching { openpgpInspectPublicKey(armored.toByteArray(Charsets.UTF_8)) }.getOrNull()
                }
            if (!importedGpgPublicKeyArmored.isNullOrBlank() && detectedKind == VaultKindUi.GOPASS_GPG) {
                persistLocalGpgPublicKey(repoDir, importedGpgPublicKeyArmored)
            }

            val recipientMlKemKeys = recipients.mapNotNull { rec ->
                if (rec.startsWith("age1tagpq1", ignoreCase = true)) {
                    extractTagpqMlkemPubkey(rec)?.joinToString("") { "%02x".format(it) }
                } else {
                    null
                }
            }.toSet()
            val pivSlot = discovery?.pivSlots?.let { slots ->
                slots.firstOrNull { slot ->
                    (slot.mlkem768PubKeyHex != null && slot.mlkem768PubKeyHex in recipientMlKemKeys) ||
                        recipients.any { it.contains(slot.recipientTagB64) }
                } ?: slots.firstOrNull()
            }
            val resolvedMlKemHex = pivSlot?.mlkem768PubKeyHex
                ?: recipientMlKemKeys.singleOrNull()
            val config = PersistedVaultConfig(
                id = vaultId,
                alias = cleanAlias,
                kind = detectedKind,
                localPath = repoDir.absolutePath,
                remoteUrl = trimmedRemote,
                useYubiKey = useYubiKey,
                yubiKeyApplet = when {
                    !useYubiKey -> null
                    detectedKind == VaultKindUi.GOPASS_GPG -> AppletKind.OPENPGP
                    pivSlot != null -> AppletKind.PIV
                    discovery?.fido2HmacSecretSupported == true -> AppletKind.FIDO2
                    else -> AppletKind.PIV
                },
                yubiKeySlot = pivSlot?.slotByte,
                yubiKeySerial = pivSlot?.serial,
                yubiKeyTagB64 = pivSlot?.recipientTagB64,
                yubiKeyPubKeySec1Hex = pivSlot?.publicKeySec1Hex,
                yubiKeyMlKem768PubKeyHex = resolvedMlKemHex,
                gpgKeyId = discovery?.openPgp?.decFingerprintHex
                    ?: manualGpgKeyId?.trim()?.ifBlank { null }
                    ?: inspectedGpg?.encryptionSubkeyFingerprints?.firstOrNull()
                    ?: inspectedGpg?.primaryFingerprintHex,
                publicRecipients = recipients,
                useHttpsToken = !httpsToken.isNullOrBlank(),
            )
            configStore.saveVaultConfig(config)
            val loaded = loadEntries(config)
            val gpgNotice = if (detectedKind == VaultKindUi.GOPASS_GPG) {
                val hasKeys = hasGpgPublicKey(config)
                val repoHasPublicKeysDir = File(repoDir, ".public-keys").isDirectory
                when {
                    !hasKeys -> "Cloned $cleanAlias. Import your public GPG key in Settings to decrypt or add .gpg entries."
                    !importedGpgPublicKeyArmored.isNullOrBlank() -> "Cloned $cleanAlias with imported public GPG key."
                    repoHasPublicKeysDir -> "Cloned $cleanAlias and detected public GPG key(s) in .public-keys/."
                    else -> null
                }
            } else {
                null
            }
            VaultSetupResult.Success(
                config = config,
                entries = loaded.entries,
                notice = gpgNotice ?: loaded.notice ?: "Cloned ${cleanAlias} (${detectedKind.label}).",
            )
        } catch (e: Exception) {
            repoDir.deleteRecursively()
            VaultSetupResult.Failure(VaultGitRepository.formatGitError(e))
        }
    }

    suspend fun loadEntries(vault: PersistedVaultConfig): VaultLoadResult = withContext(Dispatchers.IO) {
        val dir = File(vault.localPath)
        if (!dir.exists()) return@withContext VaultLoadResult(emptyList(), notice = "Vault directory missing on disk.")

        return@withContext when (vault.kind) {
            VaultKindUi.AGE_GIT, VaultKindUi.GOPASS_GPG -> {
                val paths = runCatching {
                    listVaultEntries(vault.localPath, vault.kind.toFfiKind())
                }.getOrDefault(emptyList())
                val defaultApplet = if (vault.kind == VaultKindUi.GOPASS_GPG) AppletKind.OPENPGP else (vault.yubiKeyApplet ?: AppletKind.PIV)
                val entries = paths.map { relPath ->
                    val folder = relPath.substringBeforeLast('/', "")
                    val leaf = relPath.substringAfterLast('/')
                    val title = if (folder.contains('/')) folder.substringAfterLast('/') else leaf
                    VaultEntryUi(
                        id = "${vault.id}:$relPath",
                        vaultId = vault.id,
                        path = relPath,
                        folder = folder.ifBlank { "root" },
                        title = title,
                        username = if (title != leaf) leaf else null,
                        url = null,
                        hasTotp = false,
                        requiredApplet = defaultApplet,
                    )
                }
                VaultLoadResult(entries = entries)
            }

            VaultKindUi.VOID_NATIVE -> {
                val indexFile = File(dir, "index.age")
                if (!indexFile.exists()) return@withContext VaultLoadResult(emptyList())
                val rawIndex = cachedIndexJson[vault.id] ?: run {
                    val identity = loadSecretString(ageIdentitySlot(vault.id))
                    if (identity != null) {
                        val pt = runCatching {
                            decryptAgeSoftware(indexFile.readBytes(), listOf(identity), null)
                        }.getOrNull()
                        pt?.let { String(it, Charsets.UTF_8) }?.also { cachedIndexJson[vault.id] = it }
                    } else {
                        null
                    }
                }
                if (rawIndex == null) {
                    return@withContext VaultLoadResult(
                        entries = emptyList(),
                        indexRequiresYubiKey = vault.useYubiKey,
                        notice = if (vault.useYubiKey) "Tap your YubiKey to unlock the encrypted index." else "Import an age secret key to unlock index.age.",
                    )
                }
                VaultLoadResult(entries = buildEntriesFromVoidNativeIndex(vault, rawIndex))
            }
        }
    }

    private fun buildEntriesFromVoidNativeIndex(vault: PersistedVaultConfig, rawIndex: String): List<VaultEntryUi> {
        val summaries = runCatching { parseVoidNativeIndex(rawIndex) }.getOrDefault(emptyList())
        return summaries.map { s ->
            val folder = s.path.substringBeforeLast('/', "")
            val leaf = s.path.substringAfterLast('/')
            val title = if (folder.contains('/')) folder.substringAfterLast('/') else leaf
            VaultEntryUi(
                id = s.id,
                vaultId = vault.id,
                path = s.path,
                folder = folder.ifBlank { "root" },
                title = title,
                username = if (title != leaf) leaf else null,
                url = null,
                hasTotp = false,
                entryType = s.entryType,
                tags = s.tags,
                updatedAt = s.updatedAt.toLong(),
                requiredApplet = vault.yubiKeyApplet ?: AppletKind.PIV,
                conflictOf = s.conflictOf,
                payloadUnavailable = s.payloadUnavailable,
            )
        }
    }

    private fun resolvePivIdentitiesForDecrypt(
        vault: PersistedVaultConfig,
        transport: AndroidHardwareTransport,
    ): List<FfiPivIdentity> {
        val recipientMlKemList = vault.publicRecipients.mapNotNull { rec ->
            if (rec.startsWith("age1tagpq1", ignoreCase = true)) {
                extractTagpqMlkemPubkey(rec)
            } else {
                null
            }
        }
        val recipientMlKemHexSet = recipientMlKemList.map { bytes ->
            bytes.joinToString("") { "%02x".format(it) }
        }.toSet()

        if (vault.yubiKeySlot != null && vault.yubiKeyTagB64 != null && vault.yubiKeyPubKeySec1Hex != null) {
            val storedMlKemBytes = vault.yubiKeyMlKem768PubKeyHex
                ?.takeIf { it.isNotBlank() }
                ?.let { runCatching { hexToBytes(it) }.getOrNull() }
            val resolvedMlKemBytes = storedMlKemBytes
                ?: transport.readPivSlotCertMlKemPubKey(vault.yubiKeySlot)
                ?: recipientMlKemList.singleOrNull()
            if (storedMlKemBytes == null && resolvedMlKemBytes != null) {
                val hex = resolvedMlKemBytes.joinToString("") { "%02x".format(it) }
                configStore.saveVaultConfig(vault.copy(yubiKeyMlKem768PubKeyHex = hex))
            }
            return listOf(
                FfiPivIdentity(
                    serial = (vault.yubiKeySerial ?: 0L).toUInt(),
                    slot = vault.yubiKeySlot.toUByte(),
                    recipientTagB64 = vault.yubiKeyTagB64,
                    recipientPublicKeySec1 = hexToBytes(vault.yubiKeyPubKeySec1Hex),
                    mlkem768PublicKey = resolvedMlKemBytes,
                    allowLastPinAttempt = false,
                ),
            )
        }

        // Backfill PIV slot metadata if a vault was cloned/upgraded before slot discovery completed.
        val discovered = transport.discoverPivSlotsOnOpenSession()
        if (discovered.isEmpty()) return emptyList()
        val preferred = discovered.firstOrNull { slot ->
            (slot.mlkem768PubKeyHex != null && slot.mlkem768PubKeyHex in recipientMlKemHexSet) ||
                vault.publicRecipients.any { it.contains(slot.recipientTagB64) }
        } ?: discovered.first()
        configStore.saveVaultConfig(
            vault.copy(
                yubiKeyApplet = AppletKind.PIV,
                yubiKeySlot = preferred.slotByte,
                yubiKeySerial = preferred.serial,
                yubiKeyTagB64 = preferred.recipientTagB64,
                yubiKeyPubKeySec1Hex = preferred.publicKeySec1Hex,
                yubiKeyMlKem768PubKeyHex = preferred.mlkem768PubKeyHex
                    ?: recipientMlKemHexSet.singleOrNull(),
            ),
        )
        return discovered.map { slot ->
            val mlkemBytes = slot.mlkem768PubKeyHex?.let { runCatching { hexToBytes(it) }.getOrNull() }
                ?: recipientMlKemList.singleOrNull()
            FfiPivIdentity(
                serial = slot.serial.toUInt(),
                slot = slot.slotByte.toUByte(),
                recipientTagB64 = slot.recipientTagB64,
                recipientPublicKeySec1 = hexToBytes(slot.publicKeySec1Hex),
                mlkem768PublicKey = mlkemBytes,
                allowLastPinAttempt = false,
            )
        }
    }

    /**
     * Decrypts a `void-native` vault's `index.age` synchronously on the caller's thread so NFC
     * `IsoDep` operations run immediately on YubiKit's active discovery worker before the tag closes.
     */
    fun unlockVaultIndexWithYubiKeyBlocking(
        vault: PersistedVaultConfig,
        device: YubiKeyDevice,
        transportManager: YubiKeyTransportManager,
        pin: ByteArray,
    ): VaultIndexUnlockResult {
        val indexFile = File(vault.localPath, "index.age")
        if (!indexFile.exists()) {
            pin.fill(0)
            return VaultIndexUnlockResult.Failure("Vault index file (index.age) not found on disk.")
        }
        val transport = AndroidHardwareTransport(device, transportManager)
        return try {
            val ct = indexFile.readBytes()
            val pivSpecs = resolvePivIdentitiesForDecrypt(vault, transport)
            if (pivSpecs.isEmpty()) {
                return VaultIndexUnlockResult.Failure("No age PIV slots found on this YubiKey.")
            }
            val pt = decryptAgeHardware(ct, pivSpecs, pin.copyOf(), emptyList(), null, transport)
            val indexJson = String(pt, Charsets.UTF_8)
            pt.fill(0)
            val entries = buildEntriesFromVoidNativeIndex(vault, indexJson)
            cachedIndexJson[vault.id] = indexJson
            VaultIndexUnlockResult.Success(entries)
        } catch (e: Exception) {
            VaultIndexUnlockResult.Failure(cleanHardwareError(e))
        } finally {
            pin.fill(0)
            transport.closeOpenPgpSession()
        }
    }

    suspend fun createEntry(
        vault: PersistedVaultConfig,
        path: String,
        password: String,
        metadata: Map<String, String>,
        notes: String = "",
    ): VaultWriteResult = withContext(Dispatchers.IO) {
        val dir = File(vault.localPath)
        val cleanPath = path.trim().trim('/')
        if (cleanPath.isBlank()) {
            return@withContext VaultWriteResult.Failure("Secret path cannot be empty.")
        }

        return@withContext try {
            when (vault.kind) {
                VaultKindUi.GOPASS_GPG -> {
                    val publicKeys = loadVaultGpgPublicKeys(vault)
                    if (publicKeys.isEmpty()) {
                        return@withContext VaultWriteResult.Failure(
                            "Import your OpenPGP public key in Settings before creating .gpg entries.",
                        )
                    }
                    val text = serializeSecretText(
                        FfiSecret(
                            password = password,
                            metadata = metadata,
                            rawBody = notes,
                            totpUri = null,
                        ),
                    )
                    val pt = text.toByteArray(Charsets.UTF_8)
                    val ct = openpgpEncryptToPublicKeys(pt, publicKeys)
                    pt.fill(0)
                    val target = File(dir, "$cleanPath.gpg")
                    target.parentFile?.mkdirs()
                    target.writeBytes(ct)
                    gitRepo.commitAll(dir, "Add $cleanPath")
                    val syncMsg = trySyncAfterWrite(vault)
                    val loaded = loadEntries(vault)
                    VaultWriteResult.Success(loaded.entries, syncMsg)
                }

                VaultKindUi.AGE_GIT -> {
                    val text = serializeSecretText(
                        FfiSecret(
                            password = password,
                            metadata = metadata,
                            rawBody = notes,
                            totpUri = null,
                        ),
                    )
                    val pt = text.toByteArray(Charsets.UTF_8)
                    val ct = encryptForVault(vault, pt)
                    val target = File(dir, "$cleanPath.age")
                    target.parentFile?.mkdirs()
                    target.writeBytes(ct)
                    gitRepo.commitAll(dir, "Add $cleanPath")
                    val syncMsg = trySyncAfterWrite(vault)
                    val loaded = loadEntries(vault)
                    VaultWriteResult.Success(loaded.entries, syncMsg)
                }

                VaultKindUi.VOID_NATIVE -> {
                    val ageRecipients = vault.publicRecipients.filter { it.startsWith("age1") }
                    if (ageRecipients.isEmpty()) {
                        return@withContext VaultWriteResult.Failure(
                            "Adding entries on-device requires a public age recipient in vault.json.",
                        )
                    }
                    val currentIndex = cachedIndexJson[vault.id]
                        ?: return@withContext VaultWriteResult.Failure("Unlock the vault index before adding entries.")
                    val nowMs = System.currentTimeMillis().toULong()
                    val entry = FfiVaultEntry(
                        id = "",
                        path = cleanPath,
                        entryType = "login",
                        tags = emptyList(),
                        updatedAt = nowMs,
                        secret = password,
                        metadata = metadata,
                        body = notes,
                        totpUri = null,
                        blobUuid = null,
                    )
                    val updatedIndex = upsertVoidNativeEntrySoftware(
                        repoPath = vault.localPath,
                        indexJson = currentIndex,
                        entry = entry,
                        recipients = ageRecipients,
                        deviceId = deviceId,
                        nowMs = nowMs,
                    )
                    cachedIndexJson[vault.id] = updatedIndex
                    gitRepo.commitAll(dir, "void: update entry")
                    val syncMsg = trySyncAfterWrite(vault)
                    val loaded = loadEntries(vault)
                    VaultWriteResult.Success(loaded.entries, syncMsg)
                }
            }
        } catch (e: Exception) {
            VaultWriteResult.Failure(e.message ?: "Failed to save encrypted secret.")
        }
    }

    suspend fun deleteEntry(vault: PersistedVaultConfig, entry: VaultEntryUi): VaultWriteResult =
        withContext(Dispatchers.IO) {
            val dir = File(vault.localPath)
            try {
                when (vault.kind) {
                    VaultKindUi.VOID_NATIVE -> {
                        val ageRecipients = vault.publicRecipients.filter { it.startsWith("age1") }
                        val currentIndex = cachedIndexJson[vault.id]
                            ?: return@withContext VaultWriteResult.Failure("Unlock the vault index before deleting entries.")
                        val updatedIndex = deleteVoidNativeEntrySoftware(
                            repoPath = vault.localPath,
                            indexJson = currentIndex,
                            uuid = entry.id,
                            recipients = ageRecipients,
                            deviceId = deviceId,
                            nowMs = System.currentTimeMillis().toULong(),
                        )
                        cachedIndexJson[vault.id] = updatedIndex
                        gitRepo.commitAll(dir, "void: remove entry")
                    }
                    VaultKindUi.AGE_GIT -> {
                        File(dir, "${entry.path}.age").delete()
                        gitRepo.commitAll(dir, "Remove ${entry.path}")
                    }
                    VaultKindUi.GOPASS_GPG -> {
                        File(dir, "${entry.path}.gpg").delete()
                        gitRepo.commitAll(dir, "Remove ${entry.path}")
                    }
                }
                val syncMsg = trySyncAfterWrite(vault)
                VaultWriteResult.Success(loadEntries(vault).entries, syncMsg)
            } catch (e: Exception) {
                VaultWriteResult.Failure(e.message ?: "Failed to delete entry.")
            }
        }

    suspend fun decryptEntrySoftware(
        vault: PersistedVaultConfig,
        entry: VaultEntryUi,
    ): VaultDecryptResult = withContext(Dispatchers.IO) {
        if (vault.kind == VaultKindUi.GOPASS_GPG) {
            return@withContext VaultDecryptResult.NeedsYubiKey(
                AppletKind.OPENPGP,
                "Tap your YubiKey to decrypt ${entry.title} via OpenPGP.",
            )
        }
        val identity = loadSecretString(ageIdentitySlot(vault.id))
        if (identity.isNullOrBlank()) {
            return@withContext VaultDecryptResult.NeedsYubiKey(
                vault.yubiKeyApplet ?: AppletKind.PIV,
                "Tap your YubiKey to decrypt ${entry.title}.",
            )
        }
        val ctFile = resolveEntryFile(vault, entry)
        if (!ctFile.exists()) {
            return@withContext VaultDecryptResult.Failure("Ciphertext file not found on disk.")
        }
        return@withContext try {
            val pt = decryptAgeSoftware(ctFile.readBytes(), listOf(identity), null)
            if (pt.size > VaultPayloadClassifier.MAX_PAYLOAD_BYTES) {
                pt.fill(0)
                return@withContext VaultDecryptResult.Failure("File exceeds 50 MiB RAM limit.")
            }
            val payload = classifyAgeDecryptedBytes(vault, entry, pt) { blobUuid ->
                val blobFile = File(File(vault.localPath, "blobs"), "$blobUuid.age")
                if (!blobFile.exists()) return@classifyAgeDecryptedBytes null
                decryptAgeSoftware(blobFile.readBytes(), listOf(identity), null)
            }
            if (payload.rawBytes !== pt) {
                pt.fill(0)
            }
            VaultDecryptResult.Success(payload)
        } catch (e: Exception) {
            if (vault.useYubiKey) {
                VaultDecryptResult.NeedsYubiKey(
                    vault.yubiKeyApplet ?: AppletKind.PIV,
                    "Hardware touch required for ${entry.title}.",
                )
            } else {
                VaultDecryptResult.Failure(e.message ?: "Decryption failed.")
            }
        }
    }

    /**
     * Executes YubiKey decryption synchronously on the caller's thread so NFC `IsoDep`
     * operations run immediately on YubiKit's active discovery worker before the tag closes.
     */
    fun decryptEntryWithYubiKeyBlocking(
        vault: PersistedVaultConfig,
        entry: VaultEntryUi,
        device: YubiKeyDevice,
        transportManager: YubiKeyTransportManager,
        pin: ByteArray,
    ): VaultDecryptResult {
        val ctFile = resolveEntryFile(vault, entry)
        if (!ctFile.exists()) {
            pin.fill(0)
            return VaultDecryptResult.Failure("Ciphertext file not found on disk.")
        }
        val transport = AndroidHardwareTransport(device, transportManager)
        return try {
            val ct = ctFile.readBytes()
            if (vault.kind == VaultKindUi.GOPASS_GPG) {
                val publicKeys = loadVaultGpgPublicKeys(vault)
                if (publicKeys.isEmpty()) {
                    return VaultDecryptResult.Failure(
                        "No OpenPGP public key imported for this vault. Open Settings to import your public key (.asc/.gpg) or fetch it from GitHub / keys.openpgp.org.",
                    )
                }
                val pt = openpgpDecryptMessageWithCard(ct, publicKeys, transport, pin.copyOf(), false)
                if (pt.size > VaultPayloadClassifier.MAX_PAYLOAD_BYTES) {
                    pt.fill(0)
                    return VaultDecryptResult.Failure("File exceeds 50 MiB RAM limit.")
                }
                val payload = VaultPayloadClassifier.classifyRawBytes(
                    path = entry.path,
                    rawBytes = pt,
                    passwordParser = { text ->
                        val parsed = parseSecretText(text)
                        ParsedPasswordEntry(
                            password = parsed.password,
                            metadata = parsed.metadata,
                            notes = parsed.rawBody,
                            totpUri = parsed.totpUri,
                        )
                    },
                )
                if (payload.rawBytes !== pt) {
                    pt.fill(0)
                }
                VaultDecryptResult.Success(payload)
            } else {
                val pivSpecs = resolvePivIdentitiesForDecrypt(vault, transport)
                val pt = decryptAgeHardware(ct, pivSpecs, pin.copyOf(), emptyList(), null, transport)
                if (pt.size > VaultPayloadClassifier.MAX_PAYLOAD_BYTES) {
                    pt.fill(0)
                    return VaultDecryptResult.Failure("File exceeds 50 MiB RAM limit.")
                }
                val payload = classifyAgeDecryptedBytes(vault, entry, pt) { blobUuid ->
                    val blobFile = File(File(vault.localPath, "blobs"), "$blobUuid.age")
                    if (!blobFile.exists()) return@classifyAgeDecryptedBytes null
                    decryptAgeHardware(blobFile.readBytes(), pivSpecs, pin.copyOf(), emptyList(), null, transport)
                }
                if (payload.rawBytes !== pt) {
                    pt.fill(0)
                }
                VaultDecryptResult.Success(payload)
            }
        } catch (e: Exception) {
            VaultDecryptResult.Failure(cleanHardwareError(e))
        } finally {
            pin.fill(0)
            transport.closeOpenPgpSession()
        }
    }

    suspend fun decryptEntryWithYubiKey(
        vault: PersistedVaultConfig,
        entry: VaultEntryUi,
        device: YubiKeyDevice,
        transportManager: YubiKeyTransportManager,
        pin: ByteArray,
    ): VaultDecryptResult = withContext(Dispatchers.IO) {
        decryptEntryWithYubiKeyBlocking(vault, entry, device, transportManager, pin)
    }

    private fun classifyAgeDecryptedBytes(
        vault: PersistedVaultConfig,
        entry: VaultEntryUi,
        pt: ByteArray,
        decryptBlob: (blobUuid: String) -> ByteArray?,
    ): DecryptedVaultPayload {
        if (vault.kind == VaultKindUi.VOID_NATIVE && !VaultPayloadClassifier.isLikelyBinary(pt)) {
            val decoded = runCatching { decodeAgeEntry(String(pt, Charsets.UTF_8)) }.getOrNull()
            if (decoded != null) {
                val blobUuid = decoded.blobUuid?.takeIf { it.isNotBlank() }
                if (blobUuid != null) {
                    val blobBytes = decryptBlob(blobUuid)
                    if (blobBytes != null) {
                        if (blobBytes.size > VaultPayloadClassifier.MAX_PAYLOAD_BYTES) {
                            blobBytes.fill(0)
                            error("File exceeds 50 MiB RAM limit.")
                        }
                        val payload = VaultPayloadClassifier.classifyRawBytes(
                            path = decoded.path.ifBlank { entry.path },
                            rawBytes = blobBytes,
                            passwordParser = {
                                ParsedPasswordEntry(decoded.secret, decoded.metadata, decoded.body, decoded.totpUri)
                            },
                            voidNativeEntryType = decoded.entryType,
                            declaredMime = decoded.metadata["mimeType"] ?: decoded.metadata["contentType"],
                        )
                        if (payload.rawBytes !== blobBytes) {
                            blobBytes.fill(0)
                        }
                        return payload
                    }
                }
                return VaultPayloadClassifier.classifyRawBytes(
                    path = decoded.path.ifBlank { entry.path },
                    rawBytes = pt,
                    passwordParser = {
                        ParsedPasswordEntry(decoded.secret, decoded.metadata, decoded.body, decoded.totpUri)
                    },
                    voidNativeEntryType = decoded.entryType,
                    declaredMime = decoded.metadata["mimeType"] ?: decoded.metadata["contentType"],
                )
            }
        }
        return VaultPayloadClassifier.classifyRawBytes(
            path = entry.path,
            rawBytes = pt,
            passwordParser = { text ->
                val parsed = decodeAgeEntry(text)
                ParsedPasswordEntry(
                    password = parsed.secret,
                    metadata = parsed.metadata,
                    notes = parsed.body,
                    totpUri = parsed.totpUri,
                )
            },
        )
    }

    private fun cleanHardwareError(e: Throwable): String {
        val raw = e.message?.trim().orEmpty()
        if (raw.isBlank()) return "Hardware decryption failed."
        return raw.removePrefix("detail=").trim()
    }

    suspend fun syncVault(vault: PersistedVaultConfig): GitSyncOutcome = withContext(Dispatchers.IO) {
        val token = if (vault.useHttpsToken) loadSecretString(httpsTokenSlot(vault.id)) else null
        val outcome = gitRepo.pullAndPush(File(vault.localPath), token)
        if (outcome is GitSyncOutcome.Synced && outcome.pulledChanges) {
            cachedIndexJson.remove(vault.id)
        }
        outcome
    }

    suspend fun syncVaults(targetVaultId: String? = null): VaultSyncSummary {
        val allVaults = listVaultConfigs()
        if (allVaults.isEmpty()) {
            return VaultSyncSummary(
                totalVaults = 0,
                attemptedRemoteVaults = 0,
                syncedVaults = 0,
                pulledChanges = false,
                pushedChanges = false,
                upToDateVaults = 0,
            )
        }
        val scopedVaults = if (targetVaultId != null) {
            allVaults.filter { it.id == targetVaultId }.ifEmpty { allVaults }
        } else {
            allVaults
        }
        val prefixWithAlias = scopedVaults.size > 1
        var attemptedRemote = 0
        var synced = 0
        var pulledChanges = false
        var pushedChanges = false
        var upToDate = 0
        val conflicts = mutableListOf<String>()
        val errors = mutableListOf<String>()

        scopedVaults.forEach { v ->
            if (v.remoteUrl.isNotBlank()) {
                attemptedRemote++
                val prefix = if (prefixWithAlias) "${v.alias}: " else ""
                when (val outcome = syncVault(v)) {
                    is GitSyncOutcome.Synced -> {
                        synced++
                        if (outcome.pulledChanges) pulledChanges = true
                        if (outcome.pushedChanges) pushedChanges = true
                    }
                    is GitSyncOutcome.UpToDate -> {
                        upToDate++
                    }
                    is GitSyncOutcome.Conflict -> {
                        conflicts += "$prefix${outcome.message}"
                    }
                    is GitSyncOutcome.Error -> {
                        errors += "$prefix${outcome.message}"
                    }
                }
            }
        }

        return VaultSyncSummary(
            totalVaults = scopedVaults.size,
            attemptedRemoteVaults = attemptedRemote,
            syncedVaults = synced,
            pulledChanges = pulledChanges,
            pushedChanges = pushedChanges,
            upToDateVaults = upToDate,
            conflictMessages = conflicts,
            errorMessages = errors,
        )
    }

    suspend fun syncAllVaults(): String {
        val banner = VaultSyncFormatter.formatSyncBanner(syncVaults(targetVaultId = null))
        return if (banner.detail != null) "${banner.message}: ${banner.detail}" else banner.message
    }

    fun removeVault(vaultId: String) {
        configStore.removeVaultConfig(vaultId)
        cachedIndexJson.remove(vaultId)
        keystore.clearSealedBlob(ageIdentitySlot(vaultId))
        keystore.clearSealedBlob(httpsTokenSlot(vaultId))
        getVaultRootDir(vaultId).deleteRecursively()
    }

    fun loadCachedAutofillCandidates(): List<AutofillCandidate> {
        val out = mutableListOf<AutofillCandidate>()
        for (vault in listVaultConfigs()) {
            when (vault.kind) {
                VaultKindUi.AGE_GIT, VaultKindUi.GOPASS_GPG -> {
                    val paths = runCatching {
                        listVaultEntries(vault.localPath, vault.kind.toFfiKind())
                    }.getOrDefault(emptyList())
                    paths.forEach { relPath ->
                        val folder = relPath.substringBeforeLast('/', "")
                        val leaf = relPath.substringAfterLast('/')
                        val title = if (folder.contains('/')) folder.substringAfterLast('/') else leaf
                        out += AutofillCandidate(
                            vaultId = vault.id,
                            entryId = "${vault.id}:$relPath",
                            path = relPath,
                            displayTitle = title,
                            usernameHint = if (title != leaf) leaf else null,
                            urlHint = null,
                        )
                    }
                }
                VaultKindUi.VOID_NATIVE -> {
                    val rawIndex = cachedIndexJson[vault.id] ?: continue
                    val summaries = runCatching { parseVoidNativeIndex(rawIndex) }.getOrDefault(emptyList())
                    summaries.forEach { s ->
                        val folder = s.path.substringBeforeLast('/', "")
                        val leaf = s.path.substringAfterLast('/')
                        val title = if (folder.contains('/')) folder.substringAfterLast('/') else leaf
                        out += AutofillCandidate(
                            vaultId = vault.id,
                            entryId = s.id,
                            path = s.path,
                            displayTitle = title,
                            usernameHint = if (title != leaf) leaf else null,
                            urlHint = null,
                        )
                    }
                }
            }
        }
        return out
    }

    private fun encryptForVault(vault: PersistedVaultConfig, plaintext: ByteArray): ByteArray {
        val ageRecipients = vault.publicRecipients.filter { it.startsWith("age1") }
        return if (ageRecipients.isNotEmpty()) {
            encryptAgeSoftware(plaintext, ageRecipients)
        } else if (!vault.yubiKeyPubKeySec1Hex.isNullOrBlank()) {
            encryptAgePiv(plaintext, hexToBytes(vault.yubiKeyPubKeySec1Hex))
        } else {
            error("No supported encryption recipient found for vault '${vault.alias}'.")
        }
    }

    private suspend fun trySyncAfterWrite(vault: PersistedVaultConfig): String? {
        if (vault.remoteUrl.isBlank()) return "Saved locally."
        return when (val out = syncVault(vault)) {
            is GitSyncOutcome.Synced -> "Saved & synced."
            is GitSyncOutcome.UpToDate -> "Saved & up to date."
            is GitSyncOutcome.Conflict -> out.message
            is GitSyncOutcome.Error -> "Saved locally (sync pending: ${out.message})"
        }
    }

    private fun resolveEntryFile(vault: PersistedVaultConfig, entry: VaultEntryUi): File {
        val dir = File(vault.localPath)
        return when (vault.kind) {
            VaultKindUi.VOID_NATIVE -> File(File(dir, "entries"), "${entry.id}.age")
            VaultKindUi.AGE_GIT -> File(dir, "${entry.path}.age")
            VaultKindUi.GOPASS_GPG -> File(dir, "${entry.path}.gpg")
        }
    }

    private fun sealSecret(slotKey: String, bytes: ByteArray) {
        val res = keystore.saveSealedBlob(slotKey, bytes, requireStrongBiometric = false)
        bytes.fill(0)
        if (res is KeystoreSealResult.Error) {
            error("Failed to seal credential in AndroidKeyStore: ${res.message}")
        }
    }

    private fun loadSecretString(slotKey: String): String? {
        return when (val res = keystore.loadSealedBlob(slotKey)) {
            is KeystoreSealResult.Success -> {
                val s = String(res.bytes, Charsets.UTF_8)
                res.bytes.fill(0)
                s
            }
            else -> null
        }
    }

    fun hasGpgPublicKey(vault: PersistedVaultConfig): Boolean =
        loadVaultGpgPublicKeys(vault).isNotEmpty()

    /**
     * Collects ASCII-armored OpenPGP public keys from Void's local git-excluded cache
     * (`.void-pgp-pubkeys.asc`) and from any gopass-style `<repo>/.public-keys/` directory.
     */
    fun loadVaultGpgPublicKeys(vault: PersistedVaultConfig): List<String> {
        val dir = File(vault.localPath)
        val armored = mutableListOf<String>()
        val localCache = File(dir, LOCAL_PGP_PUBKEYS_FILE)
        if (localCache.isFile) {
            runCatching {
                openpgpInspectPublicKey(localCache.readBytes()).armoredKeys
            }.onSuccess { armored.addAll(it) }
                .onFailure {
                    val raw = runCatching { localCache.readText() }.getOrNull()
                    if (!raw.isNullOrBlank() && raw.contains("BEGIN PGP PUBLIC KEY BLOCK")) {
                        armored.add(raw)
                    }
                }
        }
        val repoKeysDir = File(dir, ".public-keys")
        if (repoKeysDir.isDirectory) {
            repoKeysDir.walkTopDown()
                .maxDepth(2)
                .filter { it.isFile && it.length() in 1..1_048_576 }
                .forEach { file ->
                    runCatching {
                        openpgpInspectPublicKey(file.readBytes()).armoredKeys
                    }.onSuccess { armored.addAll(it) }
                }
        }
        return armored.distinct()
    }

    /**
     * Validates and saves an imported OpenPGP public key (`.asc`/`.gpg`/armored text) into
     * `<vaultDir>/.void-pgp-pubkeys.asc`, excluding it from Git commits via `.git/info/exclude`.
     */
    suspend fun importGpgPublicKey(
        vaultId: String,
        rawBytes: ByteArray,
        expectedDecFingerprintHex: String? = null,
        sourceLabel: String = "Imported file",
    ): Result<ImportedOpenPgpKey> = withContext(Dispatchers.IO) {
        runCatching {
            val vault = listVaultConfigs().firstOrNull { it.id == vaultId }
                ?: error("Vault not found.")
            val info = OpenPgpKeyFetcher.validateAndNormalize(
                rawBytes = rawBytes,
                expectedDecFingerprintHex = expectedDecFingerprintHex ?: vault.gpgKeyId,
                sourceLabel = sourceLabel,
            )
            persistLocalGpgPublicKey(File(vault.localPath), info.armoredBundle)
            if (vault.gpgKeyId.isNullOrBlank()) {
                val chosenFp = info.encryptionSubkeyFingerprints.firstOrNull()
                    ?: info.primaryFingerprintHex
                configStore.saveVaultConfig(vault.copy(gpgKeyId = chosenFp))
            }
            info
        }
    }

    private fun persistLocalGpgPublicKey(repoDir: File, armoredBundle: String) {
        File(repoDir, LOCAL_PGP_PUBKEYS_FILE).writeText(armoredBundle.trim() + "\n")
        ensureGitExclude(repoDir, LOCAL_PGP_PUBKEYS_FILE)
    }

    private fun ensureGitExclude(repoDir: File, pattern: String) {
        val excludeFile = File(repoDir, ".git/info/exclude")
        excludeFile.parentFile?.mkdirs()
        val existing = if (excludeFile.isFile) excludeFile.readLines() else emptyList()
        if (existing.none { it.trim() == pattern }) {
            val prefix = if (existing.isEmpty() || existing.last().isEmpty()) "" else "\n"
            excludeFile.appendText("$prefix$pattern\n")
        }
    }

    private fun ageIdentitySlot(vaultId: String) = "age_id_$vaultId"
    private fun httpsTokenSlot(vaultId: String) = "https_tok_$vaultId"

    companion object {
        const val LOCAL_PGP_PUBKEYS_FILE = ".void-pgp-pubkeys.asc"
    }

    private fun VaultKindUi.toFfiKind(): VaultKind = when (this) {
        VaultKindUi.VOID_NATIVE -> VaultKind.VOID_NATIVE
        VaultKindUi.AGE_GIT -> VaultKind.AGE_GIT
        VaultKindUi.GOPASS_GPG -> VaultKind.GOPASS_GPG
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Invalid hex string length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
