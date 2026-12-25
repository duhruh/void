package com.voidsecurity.core.hardware

import android.content.Context
import androidx.biometric.BiometricManager

/**
 * Class 3 (BIOMETRIC_STRONG) vs Class 2 (BIOMETRIC_WEAK) runtime capability report.
 * Android only allows BIOMETRIC_STRONG (fingerprint or hardware 3D/ML Face Unlock)
 * to unlock hardware-backed AndroidKeyStore / StrongBox cryptographic keys.
 */
data class BiometricCapability(
    val strongAvailable: Boolean,
    val weakAvailable: Boolean,
    val deviceCredentialAvailable: Boolean,
) {
    /** True when biometric unlock may cryptographically gate Layers 2–4 (PINs, SSH, index). */
    val canGateCryptoKeys: Boolean get() = strongAvailable

    /** True when biometric unlock may gate Layer 1 UI App Lock. */
    val canGateAppLock: Boolean get() = strongAvailable || weakAvailable || deviceCredentialAvailable

    val statusDescription: String
        get() = when {
            strongAvailable -> "Class 3 strong biometrics (Face/Fingerprint) available for hardware crypto"
            weakAvailable -> "Class 2 biometrics available for App Lock only; crypto layers require device credential"
            deviceCredentialAvailable -> "Device PIN/Pattern/Password available"
            else -> "No biometric or device lock configured"
        }

    companion object {
        fun detect(context: Context): BiometricCapability {
            val mgr = BiometricManager.from(context)
            return BiometricCapability(
                strongAvailable = mgr.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                    BiometricManager.BIOMETRIC_SUCCESS,
                weakAvailable = mgr.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK) ==
                    BiometricManager.BIOMETRIC_SUCCESS,
                deviceCredentialAvailable = mgr.canAuthenticate(BiometricManager.Authenticators.DEVICE_CREDENTIAL) ==
                    BiometricManager.BIOMETRIC_SUCCESS,
            )
        }
    }
}
