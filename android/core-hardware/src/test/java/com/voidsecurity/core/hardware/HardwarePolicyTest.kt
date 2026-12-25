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
}
