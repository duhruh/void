package com.voidsecurity.app

import android.app.Application
import android.content.Intent
import com.voidsecurity.app.data.DemoVaultFixtures
import com.voidsecurity.app.system.ACTION_QUICK_CREATE
import com.voidsecurity.app.system.AutofillAuthActivity
import com.voidsecurity.app.system.EXTRA_LAUNCH_ACTION
import com.voidsecurity.feature.autofill.AutofillBridgeProvider
import com.voidsecurity.feature.autofill.AutofillBridgeRegistry
import com.voidsecurity.feature.autofill.AutofillCandidate
import com.voidsecurity.feature.autofill.ParsedAutofillRequest

class VoidApplication : Application() {

    override fun onCreate() {
        super.onCreate()
        AutofillBridgeRegistry.provider = object : AutofillBridgeProvider {
            override fun loadCandidates(): List<AutofillCandidate> {
                return DemoVaultFixtures.entries.map { entry ->
                    AutofillCandidate(
                        vaultId = entry.vaultId,
                        entryId = entry.id,
                        path = entry.path,
                        displayTitle = entry.title,
                        usernameHint = entry.username,
                        urlHint = entry.url,
                    )
                }
            }

            override fun createUnlockIntent(
                candidate: AutofillCandidate,
                request: ParsedAutofillRequest,
            ): Intent {
                return Intent(this@VoidApplication, AutofillAuthActivity::class.java).apply {
                    putExtra(AutofillAuthActivity.EXTRA_ENTRY_PATH, candidate.path)
                    putExtra(AutofillAuthActivity.EXTRA_ENTRY_TITLE, candidate.displayTitle)
                }
            }

            override fun createSaveIntent(
                domain: String?,
                packageName: String,
                username: String?,
                password: String?,
            ): Intent {
                return Intent(this@VoidApplication, MainActivity::class.java).apply {
                    putExtra(EXTRA_LAUNCH_ACTION, ACTION_QUICK_CREATE)
                }
            }
        }
    }
}
