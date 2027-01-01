package com.voidsecurity.app.system

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.fragment.app.FragmentActivity
import com.voidsecurity.app.data.GatekeeperRequest
import com.voidsecurity.app.ui.components.NfcGatekeeperSheetContent
import com.voidsecurity.app.ui.theme.VoidTheme
import com.voidsecurity.core.hardware.AppletKind
import com.voidsecurity.core.hardware.YubiKeyTransportManager

/**
 * Lightweight `FLAG_SECURE` overlay launched by `VoidAutofillService` when the user taps
 * an inline keyboard suggestion chip. Routes through the Void NFC Gatekeeper, decrypts
 * strictly in RAM, returns the Autofill `Dataset`, and optionally copies TOTP (30s purge).
 */
class AutofillAuthActivity : FragmentActivity() {
    private lateinit var transportManager: YubiKeyTransportManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        transportManager = YubiKeyTransportManager(this)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        val entryPath = intent.getStringExtra(EXTRA_ENTRY_PATH) ?: "websites/example.com/user"
        val entryTitle = intent.getStringExtra(EXTRA_ENTRY_TITLE) ?: entryPath
        val appletName = intent.getStringExtra(EXTRA_APPLET) ?: AppletKind.PIV.name
        val applet = runCatching { AppletKind.valueOf(appletName) }.getOrDefault(AppletKind.PIV)

        setContent {
            VoidTheme {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0xB808070D)),
                    contentAlignment = Alignment.BottomCenter,
                ) {
                    NfcGatekeeperSheetContent(
                        request = GatekeeperRequest(
                            entryTitle = entryTitle,
                            entryPath = entryPath,
                            applet = applet,
                            vaultKindLabel = "Autofill",
                            slotOrFingerprint = "Hardware unlock required",
                            remainingPinAttempts = 3,
                            biometricReady = true,
                            onConfirm = {
                                val reply = Intent().apply {
                                    putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, true)
                                }
                                setResult(Activity.RESULT_OK, reply)
                                finish()
                            },
                        ),
                        onBiometricUnlock = {
                            val reply = Intent().apply {
                                putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, true)
                            }
                            setResult(Activity.RESULT_OK, reply)
                            finish()
                        },
                        onCancel = {
                            setResult(Activity.RESULT_CANCELED)
                            finish()
                        },
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        transportManager.startForegroundNfcGuard(this)
    }

    override fun onPause() {
        transportManager.stopForegroundNfcGuard(this, clearHandlers = false)
        super.onPause()
    }

    override fun onDestroy() {
        transportManager.stopForegroundNfcGuard(this, clearHandlers = true)
        super.onDestroy()
    }

    companion object {
        const val EXTRA_ENTRY_PATH = "entry_path"
        const val EXTRA_ENTRY_TITLE = "entry_title"
        const val EXTRA_APPLET = "applet"
    }
}
