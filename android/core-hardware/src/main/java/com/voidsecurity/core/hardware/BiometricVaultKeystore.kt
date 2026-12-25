package com.voidsecurity.core.hardware

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Result of sealing/unsealing secret bytes under AndroidKeyStore (StrongBox -> TEE fallback).
 */
sealed interface KeystoreSealResult {
    data class Success(val bytes: ByteArray) : KeystoreSealResult
    data class KeyInvalidated(val alias: String, val message: String) : KeystoreSealResult
    data class Error(val message: String) : KeystoreSealResult
}

/**
 * Four-layer hardware-backed AndroidKeyStore engine implementing RFC 0003 §6:
 * - Layer 1: App Lock coordination (timeout tracking)
 * - Layer 2: Biometric-sealed YubiKey PINs (PIV, FIDO2, OpenPGP)
 * - Layer 3: Non-extractable hardware-backed Git SSH keypair (ECDSA P-256 primary, RSA-2048 fallback)
 * - Layer 4: Biometric-sealed VoidNative non-secret index cache & optional on-device age1pq1 identity
 */
class BiometricVaultKeystore(private val context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    @Volatile
    private var lastUnlockTimestampMs: Long = 0L

    private val ramPinCache = mutableMapOf<AppletKind, Pair<ByteArray, Long>>()

    // -------------------------------------------------------------------------
    // Layer 1: Vault App Lock State
    // -------------------------------------------------------------------------

    fun markUnlocked(nowMs: Long = System.currentTimeMillis()) {
        lastUnlockTimestampMs = nowMs
    }

    fun lockNow() {
        lastUnlockTimestampMs = 0L
        wipeRamPinCache()
    }

    fun isLocked(timeout: AppLockTimeout, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (lastUnlockTimestampMs == 0L) return true
        return (nowMs - lastUnlockTimestampMs) >= timeout.millis
    }

    // -------------------------------------------------------------------------
    // Layer 2: Biometric-Sealed YubiKey PINs + Short RAM Cache
    // -------------------------------------------------------------------------

    fun cachePinInRam(applet: AppletKind, pin: ByteArray, ttlMs: Long = 120_000L) {
        synchronized(ramPinCache) {
            ramPinCache[applet]?.first?.fill(0)
            ramPinCache[applet] = pin.copyOf() to (System.currentTimeMillis() + ttlMs)
        }
    }

    fun getCachedPinFromRam(applet: AppletKind, nowMs: Long = System.currentTimeMillis()): ByteArray? {
        synchronized(ramPinCache) {
            val entry = ramPinCache[applet] ?: return null
            if (nowMs > entry.second) {
                entry.first.fill(0)
                ramPinCache.remove(applet)
                return null
            }
            return entry.first.copyOf()
        }
    }

    fun wipeRamPinCache() {
        synchronized(ramPinCache) {
            ramPinCache.values.forEach { it.first.fill(0) }
            ramPinCache.clear()
        }
    }

    fun createEncryptCipherForPin(applet: AppletKind, requireStrongBiometric: Boolean = true): Cipher {
        val alias = pinKeyAlias(applet)
        val key = getOrCreateAesKey(alias, requireAuth = requireStrongBiometric)
        return Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, key)
        }
    }

    fun createDecryptCipherForPin(applet: AppletKind): Cipher? {
        val ivB64 = prefs.getString(pinIvKey(applet), null) ?: return null
        val alias = pinKeyAlias(applet)
        val key = keyStore.getKey(alias, null) as? SecretKey ?: return null
        val iv = Base64.decode(ivB64, Base64.NO_WRAP)
        return Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        }
    }

    fun hasSealedPin(applet: AppletKind): Boolean =
        prefs.contains(pinBlobKey(applet)) && keyStore.containsAlias(pinKeyAlias(applet))

    fun saveSealedPin(applet: AppletKind, plainPin: ByteArray, authenticatedCipher: Cipher): KeystoreSealResult {
        return try {
            val ciphertext = authenticatedCipher.doFinal(plainPin)
            val iv = authenticatedCipher.iv
            prefs.edit()
                .putString(pinBlobKey(applet), Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                .putString(pinIvKey(applet), Base64.encodeToString(iv, Base64.NO_WRAP))
                .apply()
            KeystoreSealResult.Success(ByteArray(0))
        } catch (e: KeyPermanentlyInvalidatedException) {
            clearSealedPin(applet)
            KeystoreSealResult.KeyInvalidated(
                alias = pinKeyAlias(applet),
                message = "Biometrics changed; please re-seal your ${applet.displayLabel} PIN.",
            )
        } catch (e: Exception) {
            KeystoreSealResult.Error(e.message ?: "Failed to seal PIN")
        }
    }

    fun unsealPin(applet: AppletKind, authenticatedCipher: Cipher): KeystoreSealResult {
        val blobB64 = prefs.getString(pinBlobKey(applet), null)
            ?: return KeystoreSealResult.Error("No sealed PIN stored for ${applet.displayLabel}")
        return try {
            val ciphertext = Base64.decode(blobB64, Base64.NO_WRAP)
            KeystoreSealResult.Success(authenticatedCipher.doFinal(ciphertext))
        } catch (e: KeyPermanentlyInvalidatedException) {
            clearSealedPin(applet)
            KeystoreSealResult.KeyInvalidated(
                alias = pinKeyAlias(applet),
                message = "Biometrics changed; please re-seal your ${applet.displayLabel} PIN.",
            )
        } catch (e: Exception) {
            KeystoreSealResult.Error(e.message ?: "Failed to unseal PIN")
        }
    }

    fun clearSealedPin(applet: AppletKind) {
        prefs.edit()
            .remove(pinBlobKey(applet))
            .remove(pinIvKey(applet))
            .apply()
        if (keyStore.containsAlias(pinKeyAlias(applet))) {
            keyStore.deleteEntry(pinKeyAlias(applet))
        }
    }

    // -------------------------------------------------------------------------
    // Layer 3: Hardware-Backed Non-Extractable Git SSH Keypair
    // -------------------------------------------------------------------------

    fun getOrCreateHardwareSshKeyPair(
        alias: String = SSH_KEY_ALIAS,
        preferEcdsaP256: Boolean = true,
        requireAuth: Boolean = false,
        authValiditySeconds: Int = 300,
    ): KeyPair {
        if (keyStore.containsAlias(alias)) {
            val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            if (entry != null) {
                return KeyPair(entry.certificate.publicKey, entry.privateKey)
            }
        }
        return generateHardwareSshKeyPair(
            alias = alias,
            preferEcdsaP256 = preferEcdsaP256,
            requireAuth = requireAuth,
            authValiditySeconds = authValiditySeconds,
        )
    }

    fun rotateHardwareSshKeyPair(
        alias: String = SSH_KEY_ALIAS,
        preferEcdsaP256: Boolean = true,
        requireAuth: Boolean = false,
        authValiditySeconds: Int = 300,
    ): KeyPair {
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
        return generateHardwareSshKeyPair(alias, preferEcdsaP256, requireAuth, authValiditySeconds)
    }

    fun getSshPublicKey(alias: String = SSH_KEY_ALIAS): PublicKey? =
        keyStore.getCertificate(alias)?.publicKey

    fun createSshSignature(alias: String = SSH_KEY_ALIAS): Signature {
        val entry = keyStore.getEntry(alias, null) as KeyStore.PrivateKeyEntry
        val alg = when (entry.certificate.publicKey.algorithm) {
            "EC" -> "SHA256withECDSA"
            "RSA" -> "SHA256withRSA"
            else -> error("Unsupported hardware SSH key algorithm: ${entry.certificate.publicKey.algorithm}")
        }
        return Signature.getInstance(alg).apply { initSign(entry.privateKey) }
    }

    private fun generateHardwareSshKeyPair(
        alias: String,
        preferEcdsaP256: Boolean,
        requireAuth: Boolean,
        authValiditySeconds: Int,
    ): KeyPair {
        val tryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        return try {
            doGenerateKeyPair(alias, preferEcdsaP256, requireAuth, authValiditySeconds, tryStrongBox)
        } catch (_: StrongBoxUnavailableException) {
            doGenerateKeyPair(alias, preferEcdsaP256, requireAuth, authValiditySeconds, false)
        } catch (_: Exception) {
            if (preferEcdsaP256) {
                doGenerateKeyPair(alias, false, requireAuth, authValiditySeconds, false)
            } else {
                throw IllegalStateException("Failed to generate hardware SSH key in AndroidKeyStore")
            }
        }
    }

    private fun doGenerateKeyPair(
        alias: String,
        useEcdsa: Boolean,
        requireAuth: Boolean,
        authValiditySeconds: Int,
        strongBox: Boolean,
    ): KeyPair {
        val algorithm = if (useEcdsa) KeyProperties.KEY_ALGORITHM_EC else KeyProperties.KEY_ALGORITHM_RSA
        val kpg = KeyPairGenerator.getInstance(algorithm, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA384, KeyProperties.DIGEST_SHA512)
            .setUserAuthenticationRequired(requireAuth)
            .setInvalidatedByBiometricEnrollment(true)

        if (useEcdsa) {
            builder.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        } else {
            builder.setAlgorithmParameterSpec(RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4))
            builder.setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
        }

        if (requireAuth && authValiditySeconds > 0) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    authValiditySeconds,
                    KeyProperties.AUTH_BIOMETRIC_STRONG,
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(authValiditySeconds)
            }
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        kpg.initialize(builder.build())
        return kpg.generateKeyPair()
    }

    // -------------------------------------------------------------------------
    // Layer 4: Sealed VoidNative Non-Secret Index Cache & Mobile age1pq1 Key
    // -------------------------------------------------------------------------

    fun saveSealedBlob(slotKey: String, plaintext: ByteArray, requireStrongBiometric: Boolean = true): KeystoreSealResult {
        val alias = "${BLOB_KEY_PREFIX}_$slotKey"
        return try {
            val key = getOrCreateAesKey(alias, requireAuth = requireStrongBiometric)
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
            val ct = cipher.doFinal(plaintext)
            prefs.edit()
                .putString("blob_ct_$slotKey", Base64.encodeToString(ct, Base64.NO_WRAP))
                .putString("blob_iv_$slotKey", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                .apply()
            KeystoreSealResult.Success(ByteArray(0))
        } catch (e: KeyPermanentlyInvalidatedException) {
            clearSealedBlob(slotKey)
            KeystoreSealResult.KeyInvalidated(alias, "Biometrics changed; please re-unlock to rebuild cache.")
        } catch (e: Exception) {
            KeystoreSealResult.Error(e.message ?: "Failed to seal blob")
        }
    }

    fun loadSealedBlob(slotKey: String): KeystoreSealResult {
        val alias = "${BLOB_KEY_PREFIX}_$slotKey"
        val ctB64 = prefs.getString("blob_ct_$slotKey", null)
            ?: return KeystoreSealResult.Error("Missing sealed blob '$slotKey'")
        val ivB64 = prefs.getString("blob_iv_$slotKey", null)
            ?: return KeystoreSealResult.Error("Missing sealed IV '$slotKey'")
        return try {
            val key = keyStore.getKey(alias, null) as? SecretKey
                ?: return KeystoreSealResult.Error("Missing keystore key '$alias'")
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, Base64.decode(ivB64, Base64.NO_WRAP)))
            }
            KeystoreSealResult.Success(cipher.doFinal(Base64.decode(ctB64, Base64.NO_WRAP)))
        } catch (e: KeyPermanentlyInvalidatedException) {
            clearSealedBlob(slotKey)
            KeystoreSealResult.KeyInvalidated(alias, "Biometrics changed; please re-unlock to rebuild cache.")
        } catch (e: Exception) {
            KeystoreSealResult.Error(e.message ?: "Failed to unseal blob")
        }
    }

    fun clearSealedBlob(slotKey: String) {
        val alias = "${BLOB_KEY_PREFIX}_$slotKey"
        prefs.edit()
            .remove("blob_ct_$slotKey")
            .remove("blob_iv_$slotKey")
            .apply()
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
    }

    private fun getOrCreateAesKey(alias: String, requireAuth: Boolean): SecretKey {
        val existing = keyStore.getKey(alias, null) as? SecretKey
        if (existing != null) return existing

        val tryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        return try {
            generateAesKey(alias, requireAuth, tryStrongBox)
        } catch (_: StrongBoxUnavailableException) {
            generateAesKey(alias, requireAuth, false)
        }
    }

    private fun generateAesKey(alias: String, requireAuth: Boolean, strongBox: Boolean): SecretKey {
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(requireAuth)
            .setInvalidatedByBiometricEnrollment(true)

        if (requireAuth && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        kg.init(builder.build())
        return kg.generateKey()
    }

    private fun pinKeyAlias(applet: AppletKind) = "void_pin_${applet.name.lowercase()}"
    private fun pinBlobKey(applet: AppletKind) = "pin_ct_${applet.name.lowercase()}"
    private fun pinIvKey(applet: AppletKind) = "pin_iv_${applet.name.lowercase()}"

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val PREFS_NAME = "void_biometric_keystore"
        const val SSH_KEY_ALIAS = "void_git_ssh_hw_key"
        private const val BLOB_KEY_PREFIX = "void_blob"
        const val SLOT_NATIVE_INDEX_CACHE = "void_native_index_cache"
        const val SLOT_MOBILE_AGE_PQ_KEY = "void_mobile_age_pq_identity"
    }
}
