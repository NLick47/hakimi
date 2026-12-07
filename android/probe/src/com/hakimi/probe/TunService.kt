package com.hakimi.probe

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import java.net.Inet6Address
import java.net.InetAddress

/** TUN transparent forwarding: smoltcp runs on the real TUN fd; no HTTP proxy, no CA. */
class TunService : VpnService() {
    companion object {
        private const val TAG = "HakimiTun"
        private const val CHANNEL = "hakimi_tun"
        private const val NOTIFICATION_ID = 1003
        private const val MAX_ATTEMPTS = 3
        const val ACTION_START = "com.hakimi.probe.tun.START"
        const val ACTION_STOP = "com.hakimi.probe.tun.STOP"

        @Volatile var active = false
        @Volatile var lastError = ""
    }

    private val handler = Handler(Looper.getMainLooper())
    private val ownerToken = Prefs.token()
    private var tun: ParcelFileDescriptor? = null
    @Volatile private var starting = false
    @Volatile private var stopping = false
    private var retryDelay = 3_000L
    /** Tries since the last explicit start; retries stop at [MAX_ATTEMPTS]. */
    private var attempts = 0

    private val health = object : Runnable {
        override fun run() {
            if (stopping) return
            if (!Prefs.desired(this@TunService)) return
            if (active && Native.isTunRunning()) {
                if (lastError.isNotEmpty()) {
                    lastError = ""
                    notice()
                }
                handler.postDelayed(this, 15_000L)
            } else {
                val wasActive = active
                dropDeadTunnel()
                lastError = if (wasActive) "核心 TUN 已停止，正在重启" else lastError.ifEmpty { "VPN 尚未建立" }
                notice()
                if (!starting) startCoreAndVpn()
                scheduleHealth(retryDelay)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(
                NotificationChannel(CHANNEL, "TUN 加速", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "TUN 加速"
                    setShowBadge(false)
                }
            )
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Prefs.migrateScope(this)
        if (intent?.action == ACTION_STOP) {
            Prefs.setDesired(this, false)
            stopInternal()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_START) {
            Prefs.setDesired(this, true)
            attempts = 0
        }
        startForegroundCompat()
        if (!Prefs.desired(this)) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        stopping = false
        dropDeadTunnel()
        if (active && Native.isTunRunning()) {
            notice()
            scheduleHealth(15_000L)
        } else {
            startCoreAndVpn()
        }
        return START_STICKY
    }

    private fun startCoreAndVpn() {
        if (starting || stopping || active) return
        if (attempts >= MAX_ATTEMPTS) {
            giveUp()
            return
        }
        attempts++
        if (VpnService.prepare(this) != null) {
            fail("VPN 授权已失效")
            return
        }
        if (!Prefs.tunSupported()) {
            lastError = "当前系统不支持 TUN 模式"
            notice()
            return
        }
        starting = true
        // TUN mode needs the native library loaded but no HTTP proxy listener.
        CoreController.initOnly(this, ownerToken) { ok, error ->
            starting = false
            if (stopping) return@initOnly
            if (!Prefs.desired(this)) {
                stopInternal()
                return@initOnly
            }
            if (!ok) {
                fail(error.ifEmpty { "核心初始化失败" })
                return@initOnly
            }
            val established = try {
                establishTun()
            } catch (e: Throwable) {
                Log.e(TAG, "establishing TUN failed", e)
                lastError = "${e.javaClass.simpleName}: ${e.message}"
                false
            }
            if (!established) fail(null)
        }
    }

    /** Single failure exit: retry with backoff, or stop after [MAX_ATTEMPTS] tries. */
    private fun fail(message: String?) {
        if (stopping) return
        if (!message.isNullOrEmpty()) lastError = message
        if (attempts >= MAX_ATTEMPTS) {
            giveUp()
            return
        }
        retryDelay = (retryDelay * 2).coerceAtMost(30_000L)
        notice()
        scheduleHealth(retryDelay)
    }

    private fun giveUp() {
        Log.w(TAG, "giving up after $attempts attempts: $lastError")
        lastError = "启动失败 $attempts 次：${lastError.ifEmpty { "未知原因" }}"
        handler.removeCallbacks(health)
        stopping = true
        notice()
        stopSelf()
    }

    /** Returns true only with a live tunnel; failures leave `lastError` set. */
    private fun establishTun(): Boolean {
        val builder = Builder()
            .setSession("hakimi-tun")
            .setMtu(1500)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .setBlocking(false)
            .setMetered(false)

        // No DNS server on the VPN: keep DNS off the TCP-only TUN stack.
        val scopeOnly = Prefs.scope(this) == Prefs.SCOPE_ONLY
        val allowed = if (scopeOnly) {
            Prefs.allowedApps(this).filter { pkg ->
                pkg != packageName && runCatching { packageManager.getApplicationInfo(pkg, 0) }.isSuccess
            }
        } else emptyList()
        if (scopeOnly && allowed.isEmpty()) {
            lastError = "还没有选择应用"
            return false
        }
        if (scopeOnly) {
            allowed.forEach { pkg -> runCatching { builder.addAllowedApplication(pkg) } }
        } else {
            runCatching { builder.addDisallowedApplication(packageName) }
        }

        if (stopping) return false
        val pfd = builder.establish()
        if (pfd == null) {
            lastError = "系统未建立 VPN 接口"
            return false
        }
        if (stopping) {
            runCatching { pfd.close() }
            return false
        }
        tun = pfd
        // Rust dup()s this fd and owns its copy; Java closes `pfd` on stop.
        if (!Native.startTun(pfd.fd)) {
            lastError = Native.lastError().ifEmpty { "启动 TUN 转发失败" }
            runCatching { pfd.close() }
            tun = null
            return false
        }
        active = true
        lastError = ""
        retryDelay = 3_000L
        attempts = 0
        Log.i(TAG, "TUN established fd=${pfd.fd} scope=${if (scopeOnly) "only:${allowed.size}" else "all"}")
        notice()
        TileRefresh.request(this)
        scheduleHealth(15_000L)
        return true
    }

    private fun scheduleHealth(delay: Long) {
        handler.removeCallbacks(health)
        handler.postDelayed(health, delay)
    }

    private fun dropDeadTunnel(): Boolean {
        val running = Native.isTunRunning()
        if (running == active) return false
        active = false
        Native.stopTun()
        runCatching { tun?.close() }
        tun = null
        return true
    }

    private fun stopInternal() {
        if (stopping) return
        stopping = true
        handler.removeCallbacks(health)
        starting = false
        active = false
        Native.stopTun()
        runCatching { tun?.close() }
        tun = null
        CoreController.detach(ownerToken)
        notice(true)
        TileRefresh.request(this)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        Log.w(TAG, "TUN revoked by the system")
        stopping = true
        handler.removeCallbacks(health)
        active = false
        Native.stopTun()
        runCatching { tun?.close() }
        tun = null
        CoreController.detach(ownerToken)
        lastError = "VPN 被其他应用接管"
        notice()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopping = true
        starting = false
        handler.removeCallbacksAndMessages(null)
        if (active || tun != null) {
            Native.stopTun()
            runCatching { tun?.close() }
            tun = null
        }
        active = false
        super.onDestroy()
    }

    private fun notice(stopped: Boolean = false) {
        val title = if (stopped) "hakimi TUN" else if (active) "hakimi TUN 加速中" else "hakimi TUN"
        val body = if (stopped) "已停止" else if (active) captureLabel() else lastError.ifEmpty { "正在启动" }
        val intent = PendingIntent.getActivity(
            this, 5, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = Notification.Builder(this, CHANNEL)
            .setContentTitle(title).setContentText(body).setSmallIcon(R.drawable.ic_activity)
            .setContentIntent(intent).setOngoing(!stopped).build()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIFICATION_ID, notification, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else startForeground(NOTIFICATION_ID, notification)
        } catch (e: Exception) {
            Log.w(TAG, "foreground notice failed: ${e.message}")
        }
    }

    private fun captureLabel(): String {
        val count = Prefs.allowedApps(this).count { pkg ->
            runCatching { packageManager.getApplicationInfo(pkg, 0) }.isSuccess
        }
        return if (Prefs.scope(this) == Prefs.SCOPE_ONLY && count > 0) {
            "已接管 $count 个应用"
        } else {
            "已接管全部应用"
        }
    }

    private fun startForegroundCompat() = notice()
}
