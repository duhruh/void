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

    @Test
    fun parseOpenPgpPw1RetriesReadsByte4AndRejectsBadResponses() {
        val valid = byteArrayOf(0x00, 127, 127, 127, 3, 3, 3, 0x90.toByte(), 0x00)
        assertEquals(3.toUByte(), AndroidHardwareTransport.parseOpenPgpPw1Retries(valid))

        val zero = byteArrayOf(0x00, 127, 127, 127, 0, 3, 3, 0x90.toByte(), 0x00)
        assertEquals(0.toUByte(), AndroidHardwareTransport.parseOpenPgpPw1Retries(zero))

        val shortThrown = runCatching {
            AndroidHardwareTransport.parseOpenPgpPw1Retries(byteArrayOf(0x00, 0x01, 0x90.toByte(), 0x00))
        }.isFailure
        assertTrue("Expected short DO 0xC4 response to throw", shortThrown)

        val badSwThrown = runCatching {
            AndroidHardwareTransport.parseOpenPgpPw1Retries(
                byteArrayOf(0x00, 127, 127, 127, 3, 3, 3, 0x6A.toByte(), 0x88.toByte()),
            )
        }.isFailure
        assertTrue("Expected non-9000 status word to throw", badSwThrown)
    }
}
