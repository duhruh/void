package com.voidsecurity.core.sync

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.Base64

/**
 * Encodes hardware-backed AndroidKeyStore public keys (`ECDSA P-256` or `RSA`)
 * into canonical OpenSSH `authorized_keys` / GitHub Deploy Key format.
 */
object OpenSshKeyEncoder {

    fun encodePublicKey(publicKey: PublicKey, comment: String = "void-android"): String {
        val (keyType, blob) = when (publicKey) {
            is ECPublicKey -> {
                val out = ByteArrayOutputStream()
                val dos = DataOutputStream(out)
                val type = "ecdsa-sha2-nistp256"
                writeSshString(dos, type.toByteArray(Charsets.US_ASCII))
                writeSshString(dos, "nistp256".toByteArray(Charsets.US_ASCII))
                val x = toFixed32(publicKey.w.affineX)
                val y = toFixed32(publicKey.w.affineY)
                val point = byteArrayOf(0x04) + x + y
                writeSshString(dos, point)
                type to out.toByteArray()
            }
            is RSAPublicKey -> {
                val out = ByteArrayOutputStream()
                val dos = DataOutputStream(out)
                val type = "ssh-rsa"
                writeSshString(dos, type.toByteArray(Charsets.US_ASCII))
                writeSshMpint(dos, publicKey.publicExponent)
                writeSshMpint(dos, publicKey.modulus)
                type to out.toByteArray()
            }
            else -> throw IllegalArgumentException("Unsupported SSH public key type: ${publicKey.algorithm}")
        }
        val b64 = Base64.getEncoder().encodeToString(blob)
        return if (comment.isBlank()) "$keyType $b64" else "$keyType $b64 $comment"
    }

    /**
     * Converts a DER-encoded ECDSA signature from AndroidKeyStore (`SHA256withECDSA`)
     * into SSH wire `r || s` format (each encoded as SSH mpint).
     */
    fun derEcdsaToSshSignature(der: ByteArray): ByteArray {
        require(der.size >= 8 && der[0] == 0x30.toByte()) { "Invalid DER ECDSA signature" }
        var idx = 1
        // Handle short or long DER sequence length
        if ((der[idx].toInt() and 0x80) != 0) {
            idx += (der[idx].toInt() and 0x7F) + 1
        } else {
            idx += 1
        }
        require(der[idx] == 0x02.toByte()) { "Expected INTEGER for R" }
        val rLen = der[idx + 1].toInt() and 0xFF
        val r = BigInteger(1, der.copyOfRange(idx + 2, idx + 2 + rLen))
        idx += 2 + rLen
        require(der[idx] == 0x02.toByte()) { "Expected INTEGER for S" }
        val sLen = der[idx + 1].toInt() and 0xFF
        val s = BigInteger(1, der.copyOfRange(idx + 2, idx + 2 + sLen))

        val out = ByteArrayOutputStream()
        val dos = DataOutputStream(out)
        writeSshMpint(dos, r)
        writeSshMpint(dos, s)
        return out.toByteArray()
    }

    /** Build direct GitHub deep link to add a Deploy Key or Account SSH Key. */
    fun buildGitHubKeyDeepLink(repoSlug: String? = null): String {
        val clean = repoSlug?.trim()?.trim('/')
        return if (!clean.isNullOrBlank() && clean.contains('/')) {
            "https://github.com/$clean/settings/keys/new"
        } else {
            "https://github.com/settings/ssh/new"
        }
    }

    private fun writeSshString(dos: DataOutputStream, bytes: ByteArray) {
        dos.writeInt(bytes.size)
        dos.write(bytes)
    }

    private fun writeSshMpint(dos: DataOutputStream, value: BigInteger) {
        val bytes = value.toByteArray()
        dos.writeInt(bytes.size)
        dos.write(bytes)
    }

    private fun toFixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> ByteArray(32 - raw.size) + raw
        }
    }
}
