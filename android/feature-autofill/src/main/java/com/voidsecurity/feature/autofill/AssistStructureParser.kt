package com.voidsecurity.feature.autofill

import android.app.assist.AssistStructure
import android.view.View
import android.view.autofill.AutofillId

/**
 * Extracted autofill fields and context from an Android app or browser [AssistStructure].
 */
data class ParsedAutofillRequest(
    val packageName: String,
    val webDomain: String?,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val otpId: AutofillId?,
    val existingUsername: String?,
) {
    val hasFillableFields: Boolean
        get() = usernameId != null || passwordId != null || otpId != null

    val isBrowser: Boolean
        get() = !webDomain.isNullOrBlank() || BROWSER_PACKAGES.contains(packageName)

    companion object {
        val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "org.mozilla.firefox",
            "org.mozilla.firefox_beta",
            "com.brave.browser",
            "com.microsoft.emmx",
            "com.duckduckgo.mobile.android",
            "com.opera.browser",
            "com.vivaldi.browser",
            "org.cromite.cromite",
        )
    }
}

/**
 * Walks an [AssistStructure] to extract username/email, password, OTP fields,
 * browser `webDomain`, and Android app package name.
 */
object AssistStructureParser {

    fun parse(structure: AssistStructure): ParsedAutofillRequest {
        var packageName = ""
        var webDomain: String? = null
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var otpId: AutofillId? = null
        var existingUsername: String? = null

        for (i in 0 until structure.windowNodeCount) {
            val windowNode = structure.getWindowNodeAt(i)
            val root = windowNode.rootViewNode ?: continue
            if (packageName.isBlank()) {
                packageName = root.idPackage?.takeIf { it.isNotBlank() }
                    ?: structure.activityComponent?.packageName.orEmpty()
            }
            walkNode(root) { node ->
                if (webDomain.isNullOrBlank() && !node.webDomain.isNullOrBlank()) {
                    webDomain = normalizeDomain(node.webDomain!!)
                }
                val id = node.autofillId ?: return@walkNode
                val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
                val hintText = (node.hint ?: "").lowercase()
                val idEntry = (node.idEntry ?: "").lowercase()
                val inputType = node.inputType
                val isPasswordType = isPasswordInputType(inputType)

                when {
                    otpId == null && (hints.any { it.contains("otp") || it.contains("smsotp") } ||
                        hintText.contains("2fa") || hintText.contains("verification code") ||
                        idEntry.contains("otp") || idEntry.contains("totp")) -> {
                        otpId = id
                    }
                    passwordId == null && (hints.contains(View.AUTOFILL_HINT_PASSWORD) ||
                        hints.contains("newpassword") || isPasswordType ||
                        hintText.contains("password") || idEntry.contains("password")) -> {
                        passwordId = id
                    }
                    usernameId == null && (hints.contains(View.AUTOFILL_HINT_USERNAME) ||
                        hints.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS) ||
                        hintText.contains("email") || hintText.contains("username") ||
                        hintText.contains("login") || idEntry.contains("email") ||
                        idEntry.contains("user")) -> {
                        usernameId = id
                        existingUsername = node.autofillValue?.let { v ->
                            if (v.isText) v.textValue?.toString() else null
                        }
                    }
                }
            }
        }

        return ParsedAutofillRequest(
            packageName = packageName,
            webDomain = webDomain,
            usernameId = usernameId,
            passwordId = passwordId,
            otpId = otpId,
            existingUsername = existingUsername,
        )
    }

    fun normalizeDomain(raw: String): String {
        val cleaned = raw.trim().lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .substringBefore(':')
        return if (cleaned.startsWith("www.") && cleaned.indexOf('.', 4) != -1) {
            cleaned.removePrefix("www.")
        } else {
            cleaned
        }
    }

    private fun isPasswordInputType(inputType: Int): Boolean {
        val variation = inputType and 0x0FF0
        return variation == 0x0080 || // TYPE_TEXT_VARIATION_PASSWORD
            variation == 0x0090 || // TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            variation == 0x00E0 || // TYPE_TEXT_VARIATION_WEB_PASSWORD
            variation == 0x0010    // TYPE_NUMBER_VARIATION_PASSWORD
    }

    private fun walkNode(node: AssistStructure.ViewNode, visit: (AssistStructure.ViewNode) -> Unit) {
        visit(node)
        for (i in 0 until node.childCount) {
            walkNode(node.getChildAt(i), visit)
        }
    }
}
