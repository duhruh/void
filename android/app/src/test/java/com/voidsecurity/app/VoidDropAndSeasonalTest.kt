package com.voidsecurity.app

import com.voidsecurity.app.drop.VoidDropCrypto
import com.voidsecurity.app.ui.seasonal.ActiveHoliday
import com.voidsecurity.app.ui.seasonal.detectActiveHoliday
import java.time.LocalDate
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VoidDropAndSeasonalTest {

    @Test
    fun voidDropAesGcmEnvelopeRoundTripsAndVerifiesDigest() {
        val keyHex = VoidDropCrypto.generateAesKeyHex()
        assertEquals(64, keyHex.length)
        val payload = "ephemeral-secret-payload".toByteArray(Charsets.UTF_8)
        val env = VoidDropCrypto.encryptAesGcm(payload, keyHex)
        val decrypted = VoidDropCrypto.decryptAesGcm(env, keyHex)
        assertArrayEquals(payload, decrypted)

        val sid = VoidDropCrypto.generateSessionId()
        assertEquals(32, sid.length)
        val url = VoidDropCrypto.buildDropShareUrl(sid, keyHex)
        assertTrue(url.startsWith(VoidDropCrypto.DEFAULT_DROP_PAGE_URL))
        assertTrue(url.contains("#s=$sid&k=$keyHex"))
    }

    @Test
    fun voidDropRejectsTamperedDigest() {
        val keyHex = VoidDropCrypto.generateAesKeyHex()
        val env = VoidDropCrypto.encryptAesGcm("secret".toByteArray(), keyHex)
        val tampered = env.copy(sha256Hex = "0".repeat(64))
        var threw = false
        try {
            VoidDropCrypto.decryptAesGcm(tampered, keyHex)
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue(threw)
    }

    @Test
    fun parseDropUrlAcceptsValidDropLinksAndRejectsInvalidUrls() {
        val keyHex = VoidDropCrypto.generateAesKeyHex()
        val sid = VoidDropCrypto.generateSessionId()
        val defaultUrl = VoidDropCrypto.buildDropShareUrl(sid, keyHex)
        val parsed = VoidDropCrypto.parseDropUrl(defaultUrl)
        assertNotNull(parsed)
        assertEquals(sid, parsed?.sessionId)
        assertEquals(keyHex, parsed?.keyHex)

        val customUrl = "https://drop.example.org/drop.html?db=https%3A%2F%2Frelay.example.org#s=$sid&k=$keyHex"
        val customParsed = VoidDropCrypto.parseDropUrl(customUrl)
        assertNotNull(customParsed)
        assertEquals("https://relay.example.org", customParsed?.signalingUrl)

        assertNull(VoidDropCrypto.parseDropUrl("https://example.com"))
        assertNull(VoidDropCrypto.parseDropUrl("https://example.com/drop.html#s=short&k=bad"))
        assertNull(VoidDropCrypto.parseDropUrl("not-a-url"))
    }

    @Test
    fun seasonalSchedulerDetectsKeyHolidays() {
        assertEquals(ActiveHoliday.WINTER_FROST, detectActiveHoliday(LocalDate.of(2026, 12, 25)))
        assertEquals(ActiveHoliday.VALENTINES, detectActiveHoliday(LocalDate.of(2026, 2, 14)))
        assertEquals(ActiveHoliday.SPRING_BLOSSOM, detectActiveHoliday(LocalDate.of(2026, 4, 15)))
        assertEquals(ActiveHoliday.HALLOWEEN, detectActiveHoliday(LocalDate.of(2026, 10, 31)))
        assertEquals(ActiveHoliday.NONE, detectActiveHoliday(LocalDate.of(2026, 7, 10)))
    }
}
