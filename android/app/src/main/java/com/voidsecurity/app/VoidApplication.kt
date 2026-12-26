package com.voidsecurity.app

import android.app.Application
import android.content.Intent
import androidx.camera.camera2.Camera2Config
import androidx.camera.core.CameraXConfig
import com.voidsecurity.app.data.VaultRepositoryManager
import com.voidsecurity.app.system.ACTION_QUICK_CREATE
import com.voidsecurity.app.system.AutofillAuthActivity
import com.voidsecurity.app.system.EXTRA_LAUNCH_ACTION
import com.voidsecurity.core.hardware.BiometricVaultKeystore
import com.voidsecurity.core.sync.VaultGitRepository
import com.voidsecurity.feature.autofill.AutofillBridgeProvider
import com.voidsecurity.feature.autofill.AutofillBridgeRegistry
import com.voidsecurity.feature.autofill.AutofillCandidate
import com.voidsecurity.feature.autofill.ParsedAutofillRequest
import java.io.File

class VoidApplication : Application(), CameraXConfig.Provider {

    lateinit var vaultRepository: VaultRepositoryManager
        private set

    override fun getCameraXConfig(): CameraXConfig = Camera2Config.defaultConfig()

    override fun onCreate() {
        super.onCreate()
        val keystore = BiometricVaultKeystore(this)
        val gitRepo = VaultGitRepository.withHardwareSsh(keystore, File(filesDir, "ssh-home"))
        vaultRepository = VaultRepositoryManager(this, keystore, gitRepo)

        AutofillBridgeRegistry.provider = object : AutofillBridgeProvider {
            override fun loadCandidates(): List<AutofillCandidate> {
                return vaultRepository.loadCachedAutofillCandidates()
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
