package com.voidsecurity.feature.autofill

/**
 * Non-secret vault index record safe to query from Autofill across all three backends
 * (`VoidNativeBackend` biometric-sealed index cache, `AgeGitBackend`, `GopassGpgBackend`).
 */
data class AutofillCandidate(
    val vaultId: String,
    val entryId: String,
    val path: String,
    val displayTitle: String,
    val usernameHint: String?,
    val urlHint: String? = null,
    val packageHint: String? = null,
)

data class ScoredAutofillMatch(
    val candidate: AutofillCandidate,
    val score: Int,
)

/**
 * Matches browser `webDomain` and Android app package names against vault entries.
 * Supports `websites/<domain>/...`, `url:` metadata, and `androidapp://<pkg>` conventions.
 */
object CredentialMatcher {

    fun match(
        request: ParsedAutofillRequest,
        candidates: List<AutofillCandidate>,
        limit: Int = 5,
    ): List<ScoredAutofillMatch> {
        val domain = request.webDomain?.let { AssistStructureParser.normalizeDomain(it) }
        val pkg = request.packageName.lowercase()

        return candidates.mapNotNull { candidate ->
            val score = scoreCandidate(candidate, domain, pkg)
            if (score > 0) ScoredAutofillMatch(candidate, score) else null
        }
            .sortedWith(compareByDescending<ScoredAutofillMatch> { it.score }.thenBy { it.candidate.path })
            .take(limit)
    }

    private fun scoreCandidate(candidate: AutofillCandidate, domain: String?, pkg: String): Int {
        val pathLower = candidate.path.lowercase()
        val urlDomain = candidate.urlHint?.let { AssistStructureParser.normalizeDomain(it) }
        val pkgHint = candidate.packageHint?.lowercase()?.removePrefix("androidapp://")
        var best = 0

        if (!domain.isNullOrBlank()) {
            // Exact `websites/<domain>/...` match
            if (pathLower.startsWith("websites/$domain/") || pathLower == "websites/$domain") {
                best = maxOf(best, 100)
            }
            // Exact `url:` metadata domain match
            if (urlDomain == domain) {
                best = maxOf(best, 95)
            }
            // Subdomain or parent domain match
            val segments = pathLower.split('/')
            if (segments.any { it == domain }) {
                best = maxOf(best, 85)
            } else {
                val baseDomain = registrableTail(domain)
                if (baseDomain.length >= 4 && (pathLower.contains(baseDomain) || (urlDomain != null && urlDomain.endsWith(baseDomain)))) {
                    best = maxOf(best, 60)
                }
            }
        }

        if (pkg.isNotBlank() && !ParsedAutofillRequest.BROWSER_PACKAGES.contains(pkg)) {
            if (pkgHint == pkg || pathLower.contains(pkg)) {
                best = maxOf(best, 90)
            } else {
                val brand = pkg.split('.').lastOrNull { it.length >= 4 && it !in GENERIC_PKG_TOKENS }
                if (brand != null && pathLower.contains(brand)) {
                    best = maxOf(best, 45)
                }
            }
        }

        return best
    }

    private fun registrableTail(domain: String): String {
        val parts = domain.split('.').filter { it.isNotBlank() }
        return if (parts.size >= 2) parts.takeLast(2).joinToString(".") else domain
    }

    private val GENERIC_PKG_TOKENS = setOf("android", "mobile", "client", "main", "prod", "beta", "free")
}
