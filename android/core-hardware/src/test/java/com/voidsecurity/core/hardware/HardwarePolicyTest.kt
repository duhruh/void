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

    @Test
    fun splitExtendedApduToChainedSplitsRsa4096DecipherPayload() {
        val payload = ByteArray(513) { i -> (i and 0xFF).toByte() }
        val ext = ByteArray(7 + payload.size + 2)
        ext[0] = 0x00
        ext[1] = 0x2A
        ext[2] = 0x80.toByte()
        ext[3] = 0x86.toByte()
        ext[4] = 0x00
        ext[5] = ((payload.size shr 8) and 0xFF).toByte()
        ext[6] = (payload.size and 0xFF).toByte()
        System.arraycopy(payload, 0, ext, 7, payload.size)
        ext[ext.size - 2] = 0x00
        ext[ext.size - 1] = 0x00

        assertTrue(YubiKeyTransportManager.isExtendedLengthApdu(ext))
        val chunks = YubiKeyTransportManager.splitExtendedApduToChained(ext)
        assertEquals(3, chunks.size)
        assertEquals(0x10.toByte(), chunks[0][0])
        assertEquals(0x10.toByte(), chunks[1][0])
        assertEquals(0x00.toByte(), chunks[2][0])
        assertEquals(0x00.toByte(), chunks[2].last())

        val reassembled = chunks.flatMapIndexed { idx, frame ->
            val len = frame[4].toInt() and 0xFF
            val data = frame.copyOfRange(5, 5 + len).toList()
            if (idx == chunks.lastIndex) assertEquals(5 + len + 1, frame.size) else assertEquals(5 + len, frame.size)
            data
        }.toByteArray()
        assertTrue(payload.contentEquals(reassembled))
    }

    @Test
    fun extractMlKem768PubKeyFromExtensionValueUnwrapsOctetStringAndChecksPrefix() {
        val prefix = byteArrayOf(
            0x30, 0x82.toByte(), 0x04, 0xB2.toByte(),
            0x30, 0x0B, 0x06, 0x09,
            0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
            0x03, 0x82.toByte(), 0x04, 0xA1.toByte(), 0x00,
        )
        val ek = ByteArray(1184) { i -> ((i * 7) and 0xFF).toByte() }
        val spki = prefix + ek
        // Outer DER OCTET STRING with 0x82 2-byte length (1206 = 0x04B6)
        val extVal = byteArrayOf(0x04, 0x82.toByte(), 0x04, 0xB6.toByte()) + spki

        val parsed = YubiKeyTransportManager.extractMlKem768PubKeyFromExtensionValue(extVal)
        assertTrue(parsed != null && ek.contentEquals(parsed))

        // Corrupt prefix byte -> null
        val badPrefix = extVal.copyOf()
        badPrefix[10] = 0x00
        assertEquals(null, YubiKeyTransportManager.extractMlKem768PubKeyFromExtensionValue(badPrefix))

        // Wrong outer tag -> null
        val badTag = extVal.copyOf()
        badTag[0] = 0x30
        assertEquals(null, YubiKeyTransportManager.extractMlKem768PubKeyFromExtensionValue(badTag))

        // Truncated payload -> null
        assertEquals(
            null,
            YubiKeyTransportManager.extractMlKem768PubKeyFromExtensionValue(extVal.copyOfRange(0, extVal.size - 1)),
        )
    }

    @Test
    fun nfcGuardPolicyEvaluatesArmedCooldownAndIdleTaps() {
        // Armed handler always dispatches even inside cooldown window
        assertEquals(
            NfcTapDisposition.DISPATCH_ARMED,
            NfcGuardPolicy.evaluateTap(
                hasArmedHandler = true,
                nowElapsedMs = 1_000L,
                suppressIdleUntilMs = 5_000L,
            ),
        )
        assertEquals(
            NfcTapDisposition.DISPATCH_ARMED,
            NfcGuardPolicy.evaluateTap(
                hasArmedHandler = true,
                nowElapsedMs = 5_000L,
                suppressIdleUntilMs = 0L,
            ),
        )

        // Unarmed within cooldown is silently suppressed
        assertEquals(
            NfcTapDisposition.SUPPRESS_COOLDOWN,
            NfcGuardPolicy.evaluateTap(
                hasArmedHandler = false,
                nowElapsedMs = 4_999L,
                suppressIdleUntilMs = 5_000L,
            ),
        )

        // Unarmed at exact cooldown boundary and after notifies idle UI
        assertEquals(
            NfcTapDisposition.NOTIFY_IDLE_TAP,
            NfcGuardPolicy.evaluateTap(
                hasArmedHandler = false,
                nowElapsedMs = 5_000L,
                suppressIdleUntilMs = 5_000L,
            ),
        )
        assertEquals(
            NfcTapDisposition.NOTIFY_IDLE_TAP,
            NfcGuardPolicy.evaluateTap(
                hasArmedHandler = false,
                nowElapsedMs = 6_500L,
                suppressIdleUntilMs = 5_000L,
            ),
        )

        // Unarmed with no cooldown set (0L) notifies idle UI
        assertEquals(
            NfcTapDisposition.NOTIFY_IDLE_TAP,
            NfcGuardPolicy.evaluateTap(
                hasArmedHandler = false,
                nowElapsedMs = 1_000L,
                suppressIdleUntilMs = 0L,
            ),
        )
    }
}
