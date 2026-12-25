package com.voidsecurity.app.data

import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import uniffi.void_core.openpgpInspectPublicKey

data class ImportedOpenPgpKey(
    val primaryFingerprintHex: String,
    val userId: String?,
    val encryptionSubkeyFingerprints: List<String>,
    val armoredBundle: String,
    val matchesCardDecKey: Boolean?,
    val sourceLabel: String,
)

/**
 * Fetches, parses, normalizes, and verifies OpenPGP public keys via `void-core` (pure Rust `pgp`).
 * No OpenKeychain dependency or external keyring app is required.
 */
object OpenPgpKeyFetcher {

    private val httpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .followRedirects(true)
            .build()
    }

    /**
     * Extracts the GitHub owner/username from an SSH or HTTPS GitHub repository URL.
     * Returns null for non-GitHub URLs or malformed strings.
     */
    fun extractGitHubOwner(remoteUrl: String): String? {
        val trimmed = remoteUrl.trim()
        val ssh = Regex("""^git@github\.com:([^/\s]+)/[^/\s]+?(?:\.git)?/?$""").find(trimmed)
        if (ssh != null) return ssh.groupValues[1]
        val https = Regex("""^https?://github\.com/([^/\s]+)/[^/\s]+?(?:\.git)?/?$""").find(trimmed)
        return https?.groupValues?.get(1)
    }

    /**
     * Normalizes a hex GPG fingerprint/key ID by stripping spaces and optional `0x` prefix.
     */
    fun normalizeFingerprint(raw: String?): String? {
        val clean = raw
            ?.trim()
            ?.replace(" ", "")
            ?.replace(":", "")
            ?.removePrefix("0x")
            ?.removePrefix("0X")
            ?.uppercase()
            ?.takeIf { it.isNotBlank() && it.all { ch -> ch in '0'..'9' || ch in 'A'..'F' } }
        return clean
    }

    /**
     * Validates raw armored (single or multi-key bundle) or binary OpenPGP public key bytes
     * using `void-core`, returning normalized ASCII armor and optional YubiKey DEC key match status.
     */
    fun validateAndNormalize(
        rawBytes: ByteArray,
        expectedDecFingerprintHex: String? = null,
        sourceLabel: String = "Imported key",
    ): ImportedOpenPgpKey {
        require(rawBytes.isNotEmpty()) { "Public GPG key data is empty." }
        val info = openpgpInspectPublicKey(rawBytes)
        val expected = normalizeFingerprint(expectedDecFingerprintHex)
        val matches = if (expected != null) {
            val allFps = info.encryptionSubkeyFingerprints + info.primaryFingerprintHex
            allFps.any { fp ->
                val norm = fp.uppercase()
                norm == expected || norm.endsWith(expected) || expected.endsWith(norm)
            }
        } else {
            null
        }
        return ImportedOpenPgpKey(
            primaryFingerprintHex = info.primaryFingerprintHex,
            userId = info.userId,
            encryptionSubkeyFingerprints = info.encryptionSubkeyFingerprints,
            armoredBundle = info.armoredKeys.joinToString("\n\n"),
            matchesCardDecKey = matches,
            sourceLabel = sourceLabel,
        )
    }

    /**
     * Downloads an OpenPGP public key (armored or binary) from any HTTPS/HTTP URL
     * (such as the YubiKey OpenPGP DO `0x5F50` card URL).
     */
    suspend fun fetchFromUrl(
        url: String,
        expectedDecFingerprintHex: String? = null,
        sourceLabel: String = url,
    ): ImportedOpenPgpKey = withContext(Dispatchers.IO) {
        val cleanUrl = url.trim()
        require(cleanUrl.startsWith("https://") || cleanUrl.startsWith("http://")) {
            "Enter a valid http:// or https:// key URL."
        }
        val req = Request.Builder()
            .url(cleanUrl)
            .header("Accept", "application/pgp-keys, text/plain, application/octet-stream")
            .build()
        httpClient.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IllegalStateException("Key fetch failed (HTTP ${resp.code}) from $sourceLabel.")
            }
            val bytes = resp.body?.bytes()
                ?: throw IllegalStateException("Empty response body from $sourceLabel.")
            validateAndNormalize(
                rawBytes = bytes,
                expectedDecFingerprintHex = expectedDecFingerprintHex,
                sourceLabel = sourceLabel,
            )
        }
    }

    /**
     * Fetches a user's published public GPG key bundle from `https://github.com/<username>.gpg`.
     */
    suspend fun fetchFromGitHub(
        username: String,
        expectedDecFingerprintHex: String? = null,
    ): ImportedOpenPgpKey {
        val cleanUser = username.trim().removePrefix("@")
        require(cleanUser.isNotBlank() && Regex("""^[A-Za-z0-9-]+$""").matches(cleanUser)) {
            "Enter a valid GitHub username."
        }
        return fetchFromUrl(
            url = "https://github.com/$cleanUser.gpg",
            expectedDecFingerprintHex = expectedDecFingerprintHex,
            sourceLabel = "github.com/$cleanUser.gpg",
        )
    }

    /**
     * Fetches an OpenPGP public key by fingerprint from `https://keys.openpgp.org`.
     */
    suspend fun fetchFromKeysOpenPgpOrg(fingerprintHex: String): ImportedOpenPgpKey {
        val cleanFp = normalizeFingerprint(fingerprintHex)
            ?: throw IllegalArgumentException("Enter a valid hex GPG fingerprint before fetching from keys.openpgp.org.")
        return withContext(Dispatchers.IO) {
            val url = "https://keys.openpgp.org/vks/v1/by-fingerprint/$cleanFp"
            val req = Request.Builder()
                .url(url)
                .header("Accept", "application/pgp-keys, text/plain")
                .build()
            httpClient.newCall(req).execute().use { resp ->
                if (resp.code == 404) {
                    throw IllegalStateException(
                        "Key $cleanFp was not found on keys.openpgp.org. Try GitHub or import an .asc/.gpg file.",
                    )
                }
                if (!resp.isSuccessful) {
                    throw IllegalStateException("keys.openpgp.org returned HTTP ${resp.code}.")
                }
                val bytes = resp.body?.bytes()
                    ?: throw IllegalStateException("Empty response from keys.openpgp.org.")
                validateAndNormalize(
                    rawBytes = bytes,
                    expectedDecFingerprintHex = cleanFp,
                    sourceLabel = "keys.openpgp.org",
                )
            }
        }
    }
}
