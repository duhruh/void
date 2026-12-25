package com.voidsecurity.feature.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.util.Size
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi

/**
 * Provider bridge registered by `:app` so `:feature-autofill` stays decoupled from Compose UI.
 */
interface AutofillBridgeProvider {
    fun loadCandidates(): List<AutofillCandidate>
    fun createUnlockIntent(candidate: AutofillCandidate, request: ParsedAutofillRequest): Intent
    fun createSaveIntent(domain: String?, packageName: String, username: String?, password: String?): Intent
}

object AutofillBridgeRegistry {
    @Volatile
    var provider: AutofillBridgeProvider? = null
}

/**
 * Native Android `AutofillService` supporting:
 * - Browser `webDomain` + Android app package matching across `VoidNative`, `AgeGit`, and `GopassGpg`
 * - Android 11+ (`API 30+`) inline keyboard suggestion chips (`InlinePresentation`)
 * - Tap-to-decrypt handoff to the Void NFC Gatekeeper overlay (zero plaintext cached in service!)
 * - `SaveInfo` handoff to Void Quick Create
 */
class VoidAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val provider = AutofillBridgeRegistry.provider
        if (provider == null) {
            callback.onSuccess(null)
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure ?: run {
            callback.onSuccess(null)
            return
        }
        val parsed = AssistStructureParser.parse(structure)
        if (!parsed.hasFillableFields) {
            callback.onSuccess(null)
            return
        }

        val matches = CredentialMatcher.match(parsed, provider.loadCandidates())
        val responseBuilder = FillResponse.Builder()
        val inlineSpecs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest?.inlinePresentationSpecs.orEmpty()
        } else {
            emptyList()
        }

        matches.forEachIndexed { idx, scored ->
            val candidate = scored.candidate
            val authIntent = provider.createUnlockIntent(candidate, parsed)
            val piFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            val pendingIntent = PendingIntent.getActivity(this, idx + 1000, authIntent, piFlags)

            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
                setTextViewText(android.R.id.text1, "Void · ${candidate.displayTitle}")
                setTextViewText(
                    android.R.id.text2,
                    candidate.usernameHint ?: candidate.path,
                )
            }

            val datasetBuilder = Dataset.Builder()
            val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && idx < inlineSpecs.size) {
                buildInlineChip(inlineSpecs[idx], candidate, pendingIntent)
            } else {
                null
            }

            parsed.usernameId?.let { id ->
                if (inlinePresentation != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    datasetBuilder.setValue(id, null, presentation, inlinePresentation)
                } else {
                    datasetBuilder.setValue(id, null, presentation)
                }
            }
            parsed.passwordId?.let { id ->
                if (inlinePresentation != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    datasetBuilder.setValue(id, null, presentation, inlinePresentation)
                } else {
                    datasetBuilder.setValue(id, null, presentation)
                }
            }
            parsed.otpId?.let { id ->
                datasetBuilder.setValue(id, null, presentation)
            }

            datasetBuilder.setAuthentication(pendingIntent.intentSender)
            responseBuilder.addDataset(datasetBuilder.build())
        }

        // Offer SaveInfo handoff into Void Quick Create for new logins
        val saveIds = listOfNotNull(parsed.usernameId, parsed.passwordId).toTypedArray()
        if (saveIds.isNotEmpty()) {
            val saveType = when {
                parsed.usernameId != null && parsed.passwordId != null ->
                    SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
                parsed.passwordId != null -> SaveInfo.SAVE_DATA_TYPE_PASSWORD
                else -> SaveInfo.SAVE_DATA_TYPE_USERNAME
            }
            responseBuilder.setSaveInfo(SaveInfo.Builder(saveType, saveIds).build())
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val provider = AutofillBridgeRegistry.provider
        val structure = request.fillContexts.lastOrNull()?.structure
        if (provider == null || structure == null) {
            callback.onSuccess()
            return
        }
        val parsed = AssistStructureParser.parse(structure)
        val saveIntent = provider.createSaveIntent(
            domain = parsed.webDomain,
            packageName = parsed.packageName,
            username = parsed.existingUsername,
            password = null,
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        startActivity(saveIntent)
        callback.onSuccess()
    }

    private fun buildInlineChip(
        spec: android.widget.inline.InlinePresentationSpec,
        candidate: AutofillCandidate,
        pendingIntent: PendingIntent,
    ): InlinePresentation? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
        if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) return null
        val content = InlineSuggestionUi.newContentBuilder(pendingIntent)
            .setTitle(candidate.displayTitle)
            .apply {
                candidate.usernameHint?.takeIf { it.isNotBlank() }?.let { setSubtitle(it) }
            }
            .build()
        return InlinePresentation(content.slice, spec, false)
    }

    companion object {
        fun buildFilledDataset(
            request: ParsedAutofillRequest,
            username: String?,
            password: String?,
            totpCode: String?,
        ): Dataset {
            val builder = Dataset.Builder()
            if (!username.isNullOrBlank() && request.usernameId != null) {
                builder.setValue(request.usernameId, AutofillValue.forText(username))
            }
            if (!password.isNullOrBlank() && request.passwordId != null) {
                builder.setValue(request.passwordId, AutofillValue.forText(password))
            }
            if (!totpCode.isNullOrBlank() && request.otpId != null) {
                builder.setValue(request.otpId, AutofillValue.forText(totpCode))
            }
            return builder.build()
        }

        val DEFAULT_MIN_CHIP_SIZE = Size(120, 48)
    }
}
