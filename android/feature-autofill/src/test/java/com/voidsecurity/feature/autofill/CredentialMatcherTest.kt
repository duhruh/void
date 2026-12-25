package com.voidsecurity.feature.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CredentialMatcherTest {

    private val entries = listOf(
        AutofillCandidate("v1", "1", "websites/github.com/david", "github.com", "david", "https://github.com"),
        AutofillCandidate("v1", "2", "websites/stripe.com/ops", "stripe.com", "ops@example.com", "https://dashboard.stripe.com"),
        AutofillCandidate("v1", "3", "work/slack", "slack", "david", null, "androidapp://com.Slack"),
        AutofillCandidate("v1", "4", "websites/chase.com/personal", "chase.com", "david", "https://www.chase.com"),
    )

    @Test
    fun matchesExactBrowserDomainAndRanksHighest() {
        val req = ParsedAutofillRequest(
            packageName = "com.android.chrome",
            webDomain = "www.github.com",
            usernameId = null,
            passwordId = null,
            otpId = null,
            existingUsername = null,
        )
        val matches = CredentialMatcher.match(req, entries)
        assertEquals(1, matches.size)
        assertEquals("websites/github.com/david", matches.first().candidate.path)
        assertEquals(100, matches.first().score)
    }

    @Test
    fun matchesSubdomainAndAndroidPackage() {
        val subReq = ParsedAutofillRequest(
            packageName = "org.mozilla.firefox",
            webDomain = "login.stripe.com",
            usernameId = null,
            passwordId = null,
            otpId = null,
            existingUsername = null,
        )
        assertEquals("websites/stripe.com/ops", CredentialMatcher.match(subReq, entries).first().candidate.path)

        val appReq = ParsedAutofillRequest(
            packageName = "com.Slack",
            webDomain = null,
            usernameId = null,
            passwordId = null,
            otpId = null,
            existingUsername = null,
        )
        val appMatches = CredentialMatcher.match(appReq, entries)
        assertTrue(appMatches.isNotEmpty())
        assertEquals("work/slack", appMatches.first().candidate.path)
        assertEquals(90, appMatches.first().score)
    }

    @Test
    fun normalizesWebDomainsCleanly() {
        assertEquals("github.com", AssistStructureParser.normalizeDomain("https://www.GitHub.com:443/login?next=/"))
        assertEquals("example.org", AssistStructureParser.normalizeDomain("www.example.org"))
    }
}
