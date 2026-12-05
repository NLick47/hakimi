package com.hakimi.probe

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import java.util.concurrent.Executors

/** Asks the system to rebind the tile so it can pick up a new state. */
object TileRefresh {
    private const val TAG = "HakimiTile"

    fun request(context: Context) {
        try {
            TileService.requestListeningState(
                context,
                ComponentName(context, HakimiTileService::class.java)
            )
        } catch (error: Throwable) {
            Log.w(TAG, "requesting a tile refresh failed", error)
        }
    }
}

/**
 * Quick Settings toggle for the acceleration core.
 *
 * The tile performs the same two actions as the home screen. When CA trust or
 * VPN consent is missing it opens [MainActivity] with an explicit tile-start
 * request instead of starting a core that could not carry traffic, and it
 * routes the always-on-VPN stop through the Activity because only that path
 * can explain why the system will not let the app stop.
 */
class HakimiTileService : TileService() {
    companion object {
        private const val TAG = "HakimiTile"
        private const val REQUEST_OPEN_APP = 61
    }

    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "hakimi-tile").apply { isDaemon = true }
    }

    @Volatile
    private var busy = false

    @Volatile
    private var destroyed = false

    override fun onStartListening() {
        super.onStartListening()
        render()
    }

    override fun onTileAdded() {
        super.onTileAdded()
        render()
        TileRefresh.request(this)
    }

    override fun onClick() {
        if (busy) return
        busy = true
        render()
        worker.execute {
            try {
                handleClick()
            } catch (error: Throwable) {
                Log.w(TAG, "handling a tile click failed", error)
                main.post { busy = false }
            }
        }
    }

    private fun handleClick() {
        val app = applicationContext
        if (AccelerationControl.isRunning(app)) {
            val alwaysOn = AccelerationControl.blockedByAlwaysOn(app)
            main.post {
                busy = false
                if (alwaysOn) {
                    openApp(stop = true)
                } else {
                    AccelerationControl.stop(app)
                    render()
                    refreshLater()
                }
            }
            return
        }

        val trusted = AccelerationControl.caTrusted(app)
        val result = AccelerationControl.start(app, trusted)
        main.post {
            busy = false
            if (result == AccelerationControl.StartResult.NEEDS_APP) {
                openApp(tileStart = true)
            } else {
                render()
                refreshLater()
            }
        }
    }

    override fun onDestroy() {
        destroyed = true
        main.removeCallbacksAndMessages(null)
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun render() {
        val tile = qsTile ?: return
        val app = applicationContext
        val running = AccelerationControl.isRunning(app)

        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.icon = Icon.createWithResource(app, R.drawable.ic_tile)
        tile.label = "Hakimi"
        // Older builds published a state subtitle; clear it so an upgraded
        // tile keeps showing only the name. The color already conveys state.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = null
        }
        tile.contentDescription = when {
            busy -> "Hakimi 正在切换"
            running -> "Hakimi 已开启"
            else -> "Hakimi 已关闭"
        }
        tile.updateTile()
    }

    /**
     * The foreground services request a refresh when they establish or stop,
     * but a start that fails before reaching a service has no other reporter.
     */
    private fun refreshLater() {
        main.postDelayed({
            if (!destroyed) render()
        }, 1_500L)
    }

    private fun openApp(stop: Boolean = false, tileStart: Boolean = false) {
        val intent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            if (stop) putExtra("stop", true)
            if (tileStart) putExtra("tile_start", true)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pending = PendingIntent.getActivity(
                    this,
                    REQUEST_OPEN_APP,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                startActivityAndCollapse(pending)
            } else {
                startActivityAndCollapse(intent)
            }
        } catch (error: Throwable) {
            Log.w(TAG, "opening MainActivity from the tile failed", error)
            runCatching { startActivity(intent) }
        }
    }
}
