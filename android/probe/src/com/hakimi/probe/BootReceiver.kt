package com.hakimi.probe

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log

/** Restores the user's chosen acceleration mode after boot or an app update. */
class BootReceiver : BroadcastReceiver() {
    companion object {
        private const val TAG = "Hakimi"
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }
        if (!Prefs.desired(context)) return

        val target: Class<*>
        val action: String
        when (Prefs.mode(context)) {
            Prefs.MODE_VPN -> { target = HakimiVpnService::class.java; action = HakimiVpnService.ACTION_START }
            Prefs.MODE_TUN -> { target = TunService::class.java; action = TunService.ACTION_START }
            else -> { target = ProxyService::class.java; action = ProxyService.ACTION_START }
        }
        try {
            val serviceIntent = Intent(context, target).setAction(action)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(serviceIntent)
            } else {
                context.startService(serviceIntent)
            }
            Log.i(TAG, "restored ${target.simpleName} after system event")
        } catch (error: Throwable) {
            Log.w(TAG, "restore after boot failed", error)
        }
    }
}
