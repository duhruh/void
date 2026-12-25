package com.voidsecurity.app.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat

/**
 * Purges volatile decrypted secret caches, derived `fido2-hmac` identity buffers,
 * and RAM PIN caches the instant the device screen turns off (`ACTION_SCREEN_OFF`).
 */
class ScreenLockReceiver(
    private val onScreenLocked: () -> Unit,
) : BroadcastReceiver() {

    override fun onReceive(context: Context?, intent: Intent?) {
        if (intent?.action == Intent.ACTION_SCREEN_OFF) {
            onScreenLocked()
        }
    }

    fun register(context: Context) {
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        ContextCompat.registerReceiver(
            context,
            this,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    fun unregister(context: Context) {
        runCatching { context.unregisterReceiver(this) }
    }
}

/**
 * Short-lived in-memory cache for decrypted secrets (default 45s TTL).
 * Zero bytes ever touch disk; immediately wiped on screen-off or lock.
 */
class VolatileSecretCache(private val defaultTtlMs: Long = 45_000L) {
    private data class CachedValue(val chars: CharArray, val expiresAtMs: Long)

    private val entries = mutableMapOf<String, CachedValue>()

    @Synchronized
    fun put(key: String, secret: String, ttlMs: Long = defaultTtlMs, nowMs: Long = System.currentTimeMillis()) {
        entries.remove(key)?.chars?.fill('\u0000')
        entries[key] = CachedValue(secret.toCharArray(), nowMs + ttlMs)
    }

    @Synchronized
    fun get(key: String, nowMs: Long = System.currentTimeMillis()): String? {
        val item = entries[key] ?: return null
        if (nowMs > item.expiresAtMs) {
            item.chars.fill('\u0000')
            entries.remove(key)
            return null
        }
        return String(item.chars)
    }

    @Synchronized
    fun wipeAll() {
        entries.values.forEach { it.chars.fill('\u0000') }
        entries.clear()
    }

    @Synchronized
    fun size(): Int = entries.size
}
