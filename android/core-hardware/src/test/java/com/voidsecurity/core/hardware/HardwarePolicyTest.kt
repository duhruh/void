package com.voidsecurity.core.hardware

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HardwarePolicyTest {

    @Test
    fun lockoutGuardBlocksAtOneRemainingAttempt() {
        val blocked = PinLockoutPolicy.evaluate(AppletKind.PIV, remainingAttempts = 1, allowLastAttempt = false)
        assertTrue(blocked is LockoutCheckResult.Blocked)
        assertEquals(1, (blocked as LockoutCheckResult.Blocked).remainingAttempts)

        val blockedZero = PinLockoutPolicy.evaluate(AppletKind.OPENPGP, remainingAttempts = 0, allowLastAttempt = false)
        assertTrue(blockedZero is LockoutCheckResult.Blocked)

        val overridden = PinLockoutPolicy.evaluate(AppletKind.FIDO2, remainingAttempts = 1, allowLastAttempt = true)
        assertTrue(overridden is LockoutCheckResult.Allowed)

        val healthy = PinLockoutPolicy.evaluate(AppletKind.PIV, remainingAttempts = 3, allowLastAttempt = false)
        assertTrue(healthy is LockoutCheckResult.Allowed)
    }

    @Test
    fun biometricCapabilityEnforcesStrongOnlyForCrypto() {
        val class2Only = BiometricCapability(
            strongAvailable = false,
            weakAvailable = true,
            deviceCredentialAvailable = true,
        )
        assertFalse(class2Only.canGateCryptoKeys)
        assertTrue(class2Only.canGateAppLock)

        val class3 = BiometricCapability(
            strongAvailable = true,
            weakAvailable = true,
            deviceCredentialAvailable = true,
        )
        assertTrue(class3.canGateCryptoKeys)
        assertTrue(class3.canGateAppLock)
    }

    @Test
    fun appletBadgesMatchVoidGatekeeperLabels() {
        assertEquals("age PIV", AppletKind.PIV.badgeText)
        assertEquals("age FIDO2", AppletKind.FIDO2.badgeText)
        assertEquals("OpenPGP", AppletKind.OPENPGP.badgeText)
    }

    @Test
    fun discoveryResultCarriesOpenPgpFingerprintsAndDiagnostics() {
        val pgp = DiscoveredOpenPgpInfo(
            decFingerprintHex = "9F3A7B1C",
            pw1Retries = 3,
            publicKeyUrl = "https://github.com/example.gpg",
            sigFingerprintHex = "11223344",
        )
        val result = YubiKeyDiscoveryResult(
            transportLabel = "NFC",
            serial = 12345678L,
            pivSlots = emptyList(),
            pivPinRetries = 3,
            fido2Supported = true,
            fido2HmacSecretSupported = true,
            fido2PinRetries = 8,
            openPgp = pgp,
            diagnostics = listOf("PIV applet unavailable"),
        )
        assertEquals("9F3A7B1C", result.openPgp?.decFingerprintHex)
        assertEquals("11223344", result.openPgp?.sigFingerprintHex)
        assertEquals("https://github.com/example.gpg", result.openPgp?.publicKeyUrl)
        assertEquals(1, result.diagnostics.size)
    }
}
