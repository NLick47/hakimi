package com.hakimi.probe

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Log

/**
 * Start/stop rules shared by the Quick Settings tile.
 *
 * The Activity owns the CA-install and VPN-consent flows, so the tile only
 * performs an action it can finish on its own and otherwise sends the user
 * there. Starting a foreground service and reading the CA store must not run
 * on the main thread; callers on the tile side use a worker.
 */
object AccelerationControl {
    private const val TAG = "HakimiTile"

    enum class StartResult { STARTED, NEEDS_APP }

    /** True when the user-visible acceleration is actually running. */
    fun isRunning(context: Context): Boolean =
        when (Prefs.mode(context)) {
            Prefs.MODE_VPN -> HakimiVpnService.active
            Prefs.MODE_TUN -> TunService.active
            else -> CoreController.isRunning()
        }

    /** Always-on VPN makes an in-app stop impossible; the Activity explains it. */
    fun blockedByAlwaysOn(context: Context): Boolean =
        Prefs.mode(context) == Prefs.MODE_VPN && Prefs.systemAlwaysOn(context)

    /** Scans AndroidCAStore; only call from a worker thread. */
    fun caTrusted(context: Context): Boolean {
        val pem = runCatching { Bootstrap.caPem(context) }.getOrDefault("")
        return CaTrust.isTrusted(pem)
    }

    fun start(context: Context, caTrusted: Boolean): StartResult {
        val app = context.applicationContext
        when (Prefs.mode(app)) {
            Prefs.MODE_VPN -> {
                if (!caTrusted) return StartResult.NEEDS_APP
                if (!Prefs.vpnSupported()) return StartResult.NEEDS_APP
                if (VpnService.prepare(app) != null) return StartResult.NEEDS_APP
                return startService(app, HakimiVpnService::class.java, HakimiVpnService.ACTION_START)
            }
            Prefs.MODE_TUN -> {
                // TUN mode needs no CA; only the VPN consent dialog.
                if (!Prefs.tunSupported()) return StartResult.NEEDS_APP
                if (VpnService.prepare(app) != null) return StartResult.NEEDS_APP
                return startService(app, TunService::class.java, TunService.ACTION_START)
            }
            else -> return startService(app, ProxyService::class.java, ProxyService.ACTION_START)
        }
    }

    fun stop(context: Context) {
        val app = context.applicationContext
        val target: Class<*>
        val action: String
        when (Prefs.mode(app)) {
            Prefs.MODE_VPN -> { target = HakimiVpnService::class.java; action = HakimiVpnService.ACTION_STOP }
            Prefs.MODE_TUN -> { target = TunService::class.java; action = TunService.ACTION_STOP }
            else -> { target = ProxyService::class.java; action = ProxyService.ACTION_STOP }
        }
        try {
            app.startService(Intent(app, target).setAction(action))
        } catch (error: Throwable) {
            Log.w(TAG, "stopping from the tile failed", error)
        }
    }

    private fun startService(
        context: Context,
        target: Class<*>,
        action: String,
    ): StartResult = try {
        val intent = Intent(context, target).setAction(action)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
        StartResult.STARTED
    } catch (error: Throwable) {
        // A background-start rejection is recoverable by tapping the tile,
        // which opens the Activity and lets the user start it there.
        Log.w(TAG, "starting from the tile failed", error)
        StartResult.NEEDS_APP
    }
}
