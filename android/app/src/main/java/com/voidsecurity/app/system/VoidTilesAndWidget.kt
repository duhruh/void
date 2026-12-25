package com.voidsecurity.app.system

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.RemoteViews
import com.voidsecurity.app.MainActivity
import com.voidsecurity.app.R

const val EXTRA_LAUNCH_ACTION = "com.voidsecurity.app.EXTRA_LAUNCH_ACTION"
const val ACTION_QUICK_SEARCH = "quick_search"
const val ACTION_QUICK_CREATE = "quick_create"
const val ACTION_PWGEN = "pwgen"
const val EXTRA_DEMO_SCREEN = "com.voidsecurity.app.EXTRA_DEMO_SCREEN"

/**
 * Android Quick Settings Tile launching Void Quick Access Search (`/new domain user`).
 */
class VoidSearchTileService : TileService() {
    override fun onStartListening() {
        qsTile?.apply {
            state = Tile.STATE_ACTIVE
            label = getString(R.string.tile_quick_search)
            updateTile()
        }
    }

    override fun onClick() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(EXTRA_LAUNCH_ACTION, ACTION_QUICK_SEARCH)
        }
        launchTileActivity(intent)
    }

    private fun launchTileActivity(intent: Intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this,
                101,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}

/**
 * Android Quick Settings Tile launching Void CSPRNG Password Generator sheet.
 */
class VoidPwgenTileService : TileService() {
    override fun onStartListening() {
        qsTile?.apply {
            state = Tile.STATE_ACTIVE
            label = getString(R.string.tile_pwgen)
            updateTile()
        }
    }

    override fun onClick() {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(EXTRA_LAUNCH_ACTION, ACTION_PWGEN)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this,
                102,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}

/**
 * Home Screen Quick Search Widget styled in Void v3 Obsidian Singularity.
 */
class VoidSearchWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray,
    ) {
        appWidgetIds.forEach { widgetId ->
            val searchIntent = Intent(context, MainActivity::class.java).apply {
                putExtra(EXTRA_LAUNCH_ACTION, ACTION_QUICK_SEARCH)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
            val searchPi = PendingIntent.getActivity(
                context,
                200 + widgetId,
                searchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val views = RemoteViews(context.packageName, R.layout.widget_void_search).apply {
                setOnClickPendingIntent(R.id.widget_search_root, searchPi)
            }
            appWidgetManager.updateAppWidget(widgetId, views)
        }
    }
}
