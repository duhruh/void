package com.voidsecurity.app.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Concealed, auto-purging clipboard manager enforcing:
 * - Android 13+ `ClipDescription.EXTRA_IS_SENSITIVE = true` (excludes secrets from Gboard/history)
 * - Configurable countdown purge (default 30s, matching Void Desktop `config.json`)
 * - Immediate manual wipe on screen lock / app panic
 */
class VoidClipboardManager(
    context: Context,
    private val scope: CoroutineScope,
) {
    private val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private var purgeJob: Job? = null

    private val _remainingSeconds = MutableStateFlow(0)
    val remainingSeconds: StateFlow<Int> = _remainingSeconds.asStateFlow()

    private val _lastLabel = MutableStateFlow<String?>(null)
    val lastLabel: StateFlow<String?> = _lastLabel.asStateFlow()

    fun copySecret(label: String, secret: String, purgeDelaySeconds: Int = 30) {
        val clip = ClipData.newPlainText(label, secret)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        _lastLabel.value = label

        purgeJob?.cancel()
        if (purgeDelaySeconds <= 0) {
            _remainingSeconds.value = 0
            return
        }
        _remainingSeconds.value = purgeDelaySeconds
        purgeJob = scope.launch {
            var left = purgeDelaySeconds
            while (left > 0) {
                delay(1000L)
                left -= 1
                _remainingSeconds.value = left
            }
            clearNow()
        }
    }

    fun clearNow() {
        purgeJob?.cancel()
        purgeJob = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { clipboard.clearPrimaryClip() }
        } else {
            runCatching { clipboard.setPrimaryClip(ClipData.newPlainText("", "")) }
        }
        _remainingSeconds.value = 0
        _lastLabel.value = null
    }
}
