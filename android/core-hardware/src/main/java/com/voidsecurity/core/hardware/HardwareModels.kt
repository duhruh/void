package com.voidsecurity.core.hardware

import kotlinx.serialization.Serializable

/** Supported YubiKey smartcard applets routed through the Void NFC Gatekeeper. */
@Serializable
enum class AppletKind(val displayLabel: String, val badgeText: String) {
    PIV("PIV (age-plugin-yubikey)", "age PIV"),
    FIDO2("FIDO2 CTAP2 (hmac-secret)", "age FIDO2"),
    OPENPGP("OpenPGP (legacy gopass)", "OpenPGP"),
}

/** User-configurable PIN storage mode per applet. */
@Serializable
enum class PinStorageMode(val label: String) {
    BIOMETRIC_SEALED("Biometric-Sealed (Recommended)"),
    RAM_SESSION_CACHE("Short RAM Session Cache"),
    PROMPT_EVERY_TIME("Prompt Every Time"),
}

/** App lock timeout options (Layer 1). */
@Serializable
enum class AppLockTimeout(val label: String, val millis: Long) {
    IMMEDIATE("Immediately", 0L),
    SECONDS_30("30 seconds", 30_000L),
    MINUTE_1("1 minute", 60_000L),
    MINUTES_5("5 minutes", 300_000L),
}

/** SSH signing biometric policy (Layer 3). */
@Serializable
enum class SshAuthPolicy(val label: String) {
    SESSION_WINDOW("Unlock on app open (5 min)"),
    PER_PUSH("Biometric per push"),
    UNATTENDED_BACKGROUND("Unattended background sync"),
}

/** Discovered PIV retired slot (`0x82..=0x95`) carrying an `age-plugin-yubikey` identity. */
@Serializable
data class DiscoveredPivSlot(
    val serial: Long,
    val slotByte: Int,
    val slotName: String,
    val recipientTagB64: String,
    val publicKeySec1Hex: String,
    val mlkem768PubKeyHex: String? = null,
)

/** Discovered OpenPGP smartcard summary (`0x6E` / `0xC4` / `0x5F50`). */
@Serializable
data class DiscoveredOpenPgpInfo(
    val decFingerprintHex: String?,
    val pw1Retries: Int,
    val publicKeyUrl: String?,
    val sigFingerprintHex: String? = null,
)

/** Combined triple-applet discovery result from a single YubiKey NFC/USB-C tap. */
@Serializable
data class YubiKeyDiscoveryResult(
    val transportLabel: String,
    val serial: Long?,
    val pivSlots: List<DiscoveredPivSlot>,
    val pivPinRetries: Int?,
    val fido2Supported: Boolean,
    val fido2HmacSecretSupported: Boolean,
    val fido2PinRetries: Int?,
    val openPgp: DiscoveredOpenPgpInfo?,
    val diagnostics: List<String> = emptyList(),
)

/** Triple-applet PIN lockout guard result evaluated BEFORE sending VERIFY. */
sealed interface LockoutCheckResult {
    data class Allowed(val remainingAttempts: Int) : LockoutCheckResult
    data class Blocked(val applet: AppletKind, val remainingAttempts: Int) : LockoutCheckResult
}

object PinLockoutPolicy {
    const val DEFAULT_ABORT_THRESHOLD = 1

    fun evaluate(
        applet: AppletKind,
        remainingAttempts: Int,
        allowLastAttempt: Boolean = false,
        threshold: Int = DEFAULT_ABORT_THRESHOLD,
    ): LockoutCheckResult {
        return if (remainingAttempts <= threshold && !allowLastAttempt) {
            LockoutCheckResult.Blocked(applet, remainingAttempts)
        } else {
            LockoutCheckResult.Allowed(remainingAttempts)
        }
    }
}
