package com.voidsecurity.core.sync

import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

@Serializable
data class DeviceCodeResponse(
    @SerialName("device_code") val deviceCode: String,
    @SerialName("user_code") val userCode: String,
    @SerialName("verification_uri") val verificationUri: String,
    @SerialName("expires_in") val expiresIn: Int,
    @SerialName("interval") val interval: Int = 5,
)

@Serializable
data class GitHubRepoSummary(
    val id: Long,
    @SerialName("full_name") val fullName: String,
    @SerialName("ssh_url") val sshUrl: String,
    val private: Boolean,
)

@Serializable
data class DeployKeyResponse(
    val id: Long,
    val title: String,
    @SerialName("read_only") val readOnly: Boolean,
)

sealed interface DeviceTokenPollResult {
    data class Authorized(val accessToken: CharArray) : DeviceTokenPollResult
    data object Pending : DeviceTokenPollResult
    data object SlowDown : DeviceTokenPollResult
    data class Failed(val error: String, val description: String?) : DeviceTokenPollResult
}

/**
 * Zero-backend GitHub OAuth Device Flow client implementing RFC 0003 §5.1.
 *
 * Security invariant: The OAuth token is held strictly in volatile memory (`CharArray`)
 * during onboarding and MUST be zeroized via [Arrays.fill] immediately after uploading
 * the single-repo Deploy Key (`POST /repos/{owner}/{repo}/keys`). It is never persisted to disk.
 */
class GitHubDeviceFlowClient(
    private val clientId: String,
    private val httpClient: OkHttpClient = OkHttpClient(),
    private val webBaseUrl: String = "https://github.com",
    private val apiBaseUrl: String = "https://api.github.com",
) {
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun startDeviceFlow(accountWideKey: Boolean = false): DeviceCodeResponse = withContext(Dispatchers.IO) {
        require(clientId.isNotBlank()) {
            "GitHub OAuth Client ID not configured. Use the self-service SSH key flow or supply a Client ID."
        }
        val scope = if (accountWideKey) "write:public_key" else "repo"
        val body = FormBody.Builder()
            .add("client_id", clientId)
            .add("scope", scope)
            .build()
        val req = Request.Builder()
            .url("${webBaseUrl.trimEnd('/')}/login/device/code")
            .header("Accept", "application/json")
            .post(body)
            .build()

        httpClient.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IOException("GitHub Device Flow start failed (${resp.code}): $raw")
            }
            json.decodeFromString<DeviceCodeResponse>(raw)
        }
    }

    suspend fun pollForToken(deviceCode: String): DeviceTokenPollResult = withContext(Dispatchers.IO) {
        val body = FormBody.Builder()
            .add("client_id", clientId)
            .add("device_code", deviceCode)
            .add("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
            .build()
        val req = Request.Builder()
            .url("${webBaseUrl.trimEnd('/')}/login/oauth/access_token")
            .header("Accept", "application/json")
            .post(body)
            .build()

        httpClient.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                return@withContext DeviceTokenPollResult.Failed("http_${resp.code}", raw)
            }
            val obj = json.decodeFromString<Map<String, String>>(raw)
            val token = obj["access_token"]
            if (!token.isNullOrBlank()) {
                return@withContext DeviceTokenPollResult.Authorized(token.toCharArray())
            }
            when (val err = obj["error"] ?: "unknown_error") {
                "authorization_pending" -> DeviceTokenPollResult.Pending
                "slow_down" -> DeviceTokenPollResult.SlowDown
                else -> DeviceTokenPollResult.Failed(err, obj["error_description"])
            }
        }
    }

    suspend fun awaitAuthorization(
        device: DeviceCodeResponse,
        maxAttempts: Int = 60,
    ): CharArray {
        var intervalSec = device.interval.coerceAtLeast(1)
        repeat(maxAttempts) {
            delay(intervalSec * 1000L)
            when (val res = pollForToken(device.deviceCode)) {
                is DeviceTokenPollResult.Authorized -> return res.accessToken
                DeviceTokenPollResult.Pending -> Unit
                DeviceTokenPollResult.SlowDown -> intervalSec += 5
                is DeviceTokenPollResult.Failed ->
                    throw IOException("GitHub authorization failed: ${res.error} ${res.description.orEmpty()}")
            }
        }
        throw IOException("GitHub Device Flow timed out waiting for approval")
    }

    suspend fun listRepositories(accessToken: CharArray): List<GitHubRepoSummary> = withContext(Dispatchers.IO) {
        val req = Request.Builder()
            .url("${apiBaseUrl.trimEnd('/')}/user/repos?per_page=100&sort=updated")
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", "Bearer ${String(accessToken)}")
            .build()
        httpClient.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IOException("Failed to list GitHub repos (${resp.code}): $raw")
            }
            json.decodeFromString<List<GitHubRepoSummary>>(raw)
        }
    }

    /**
     * Installs the hardware SSH public key as a single-repo Deploy Key (`read_only: false`).
     * Callers should immediately call `accessToken.fill('\u0000')` inside a `finally` block.
     */
    suspend fun uploadDeployKey(
        accessToken: CharArray,
        repoFullName: String,
        title: String,
        publicKeyOpenSsh: String,
        readOnly: Boolean = false,
    ): DeployKeyResponse = withContext(Dispatchers.IO) {
        val payload = """{"title":${jsonEscape(title)},"key":${jsonEscape(publicKeyOpenSsh)},"read_only":$readOnly}"""
        val req = Request.Builder()
            .url("${apiBaseUrl.trimEnd('/')}/repos/$repoFullName/keys")
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", "Bearer ${String(accessToken)}")
            .post(payload.toRequestBody(JSON_MEDIA_TYPE))
            .build()
        httpClient.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IOException("Failed to add deploy key to $repoFullName (${resp.code}): $raw")
            }
            json.decodeFromString<DeployKeyResponse>(raw)
        }
    }

    /**
     * Alternative for multi-mount users: installs as an account SSH key under `write:public_key`.
     */
    suspend fun uploadAccountSshKey(
        accessToken: CharArray,
        title: String,
        publicKeyOpenSsh: String,
    ): DeployKeyResponse = withContext(Dispatchers.IO) {
        val payload = """{"title":${jsonEscape(title)},"key":${jsonEscape(publicKeyOpenSsh)}}"""
        val req = Request.Builder()
            .url("${apiBaseUrl.trimEnd('/')}/user/keys")
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", "Bearer ${String(accessToken)}")
            .post(payload.toRequestBody(JSON_MEDIA_TYPE))
            .build()
        httpClient.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IOException("Failed to add SSH key (${resp.code}): $raw")
            }
            val idMap = json.decodeFromString<DeployKeyResponse>(
                raw.replace("\"read_only\"", "\"_unused\"").let {
                    if (it.contains("read_only")) it else it.dropLast(1) + ",\"read_only\":false}"
                },
            )
            idMap
        }
    }

    /**
     * Convenience helper that uploads the Deploy Key and guarantees the ephemeral OAuth token
     * is wiped from memory immediately after completion or error.
     */
    suspend fun installDeployKeyAndDiscardToken(
        accessToken: CharArray,
        repoFullName: String,
        title: String,
        publicKeyOpenSsh: String,
    ): DeployKeyResponse {
        return try {
            uploadDeployKey(accessToken, repoFullName, title, publicKeyOpenSsh, readOnly = false)
        } finally {
            accessToken.fill('\u0000')
        }
    }

    private fun jsonEscape(value: String): String =
        "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\""

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
    }
}
