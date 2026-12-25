package com.voidsecurity.app.drop

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Void Drop mobile crypto & signaling envelope compatible with Void Desktop's
 * Firebase RTDB v2 signaling (`src/renderer/utils/voidDropSignaling.ts`) and
 * RFC 0001 Envelope v3 (`AES-256-GCM` + `SHA-256` manifest digest, RAM-only).
 */
object VoidDropCrypto {
    const val DEFAULT_SIGNALING_URL = "https://void-52b64-default-rtdb.firebaseio.com/"
    const val DEFAULT_DROP_PAGE_URL = "https://duhruh.me/void/drop.html"
    private const val GCM_TAG_BITS = 128
    private const val IV_BYTES = 12
    private val rng = SecureRandom()

    data class EncryptedDropEnvelope(
        val ivBase64: String,
        val ciphertextBase64: String,
        val sha256Hex: String,
    )

    fun generateAesKeyHex(): String {
        val bytes = ByteArray(32)
        rng.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun generateSessionId(): String {
        val bytes = ByteArray(16)
        rng.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    fun encryptAesGcm(plaintext: ByteArray, keyHex: String): EncryptedDropEnvelope {
        val keyBytes = hexToBytes(keyHex)
        require(keyBytes.size == 32) { "Expected 256-bit AES key" }
        val iv = ByteArray(IV_BYTES).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        }
        val ct = cipher.doFinal(plaintext)
        keyBytes.fill(0)
        return EncryptedDropEnvelope(
            ivBase64 = Base64.getEncoder().withoutPadding().encodeToString(iv),
            ciphertextBase64 = Base64.getEncoder().withoutPadding().encodeToString(ct),
            sha256Hex = sha256Hex(plaintext),
        )
    }

    fun decryptAesGcm(envelope: EncryptedDropEnvelope, keyHex: String): ByteArray {
        val keyBytes = hexToBytes(keyHex)
        require(keyBytes.size == 32) { "Expected 256-bit AES key" }
        val iv = Base64.getDecoder().decode(envelope.ivBase64)
        val ct = Base64.getDecoder().decode(envelope.ciphertextBase64)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
        }
        val pt = cipher.doFinal(ct)
        keyBytes.fill(0)
        check(sha256Hex(pt).equals(envelope.sha256Hex, ignoreCase = true)) {
            "Void Drop SHA-256 integrity digest mismatch"
        }
        return pt
    }

    fun buildDropShareUrl(
        sessionId: String,
        aesKeyHex: String,
        dbUrl: String = DEFAULT_SIGNALING_URL,
    ): String {
        val encodedDb = java.net.URLEncoder.encode(dbUrl.trimEnd('/'), "UTF-8")
        return "$DEFAULT_DROP_PAGE_URL?db=$encodedDb#s=$sessionId&k=$aesKeyHex"
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Invalid hex string" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
