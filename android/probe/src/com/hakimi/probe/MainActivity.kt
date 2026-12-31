package com.hakimi.probe

import android.Manifest
import android.app.Activity
import android.app.KeyguardManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.Toast
import com.hakimi.probe.ui.BackdropView
import com.hakimi.probe.ui.BottomNav
import com.hakimi.probe.ui.CaSetupSheet
import com.hakimi.probe.ui.CoreData
import com.hakimi.probe.ui.CoreParser
import com.hakimi.probe.ui.DiagnoseOutcome
import com.hakimi.probe.ui.DiagnoseResultSheet
import com.hakimi.probe.ui.AppsScopeSheet
import com.hakimi.probe.ui.HomeScreen
import com.hakimi.probe.ui.Host
import com.hakimi.probe.ui.Palette
import com.hakimi.probe.ui.SettingsScreen
import com.hakimi.probe.ui.Sheet
import com.hakimi.probe.ui.UserIpsPage
import com.hakimi.probe.ui.Sheets
import com.hakimi.probe.ui.SiteDetailSheet
import com.hakimi.probe.ui.SiteEditorSheet
import com.hakimi.probe.ui.SiteInfo
import com.hakimi.probe.ui.SitesScreen
import com.hakimi.probe.ui.TopBar
import com.hakimi.probe.ui.TransferSheets
import com.hakimi.probe.ui.UpdateSheet
import com.hakimi.probe.ui.column
import com.hakimi.probe.ui.clickOnce
import com.hakimi.probe.ui.dp
import com.hakimi.probe.ui.edgeToEdge
import com.hakimi.probe.ui.gradient
import com.hakimi.probe.ui.monospace
import com.hakimi.probe.ui.padBottomForSystemBars
import com.hakimi.probe.ui.padTopForSystemBars
import com.hakimi.probe.ui.rounded
import com.hakimi.probe.ui.row
import com.hakimi.probe.ui.selectableBackground
import com.hakimi.probe.ui.text
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : Activity(), Host {
    companion object {
        private const val TAG = "Hakimi"
        private const val REQUEST_SAVE_CA = 42
        private const val REQUEST_NOTIFICATIONS = 43
        private const val REQUEST_VPN = 44

        /** Automatic checks are spaced a day apart; manual checks ignore this. */
        private const val UPDATE_INTERVAL_MS = 24L * 60 * 60 * 1000
    }

    /** Trusted in either the user store or the system store. */
    @Volatile
    private var userCaTrusted = false

    @Volatile
    private var caChecked = false

    @Volatile
    private var resumed = false

    override val caReady: Boolean
        get() = caChecked

    override val caLockReady: Boolean
        get() = Build.VERSION.SDK_INT < Build.VERSION_CODES.R ||
            getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    private var lastCaExportName = ""

    override val caExportName: String
        get() = lastCaExportName.ifEmpty { Prefs.caExportName(this) }

    @Volatile
    private var data: CoreData = CoreParser.parse("{}", "{}", false)

    override val core: CoreData
        get() = data

    @Volatile
    private var probeInFlight = false

    override val probing: Boolean
        get() = probeInFlight

    override val startingAcceleration: Boolean
        get() = starting

    override val refreshingCatalogs: Boolean
        get() = catalogsRefreshing

    override val diagnosing: Boolean
        get() = diagnosingNow

    override val loadingLog: Boolean
        get() = logLoading

    override val exportingDiagnostics: Boolean
        get() = diagnosticsExporting

    override val savingConfig: Boolean
        get() = configSaving

    override val exportingSites: Boolean
        get() = exportingSitesNow

    override val importingSites: Boolean
        get() = importingSitesNow

    private var appVersionName = "0.0.0"
    private var coreVersionName = ""

    override val appVersion: String
        get() = appVersionName

    override val coreVersion: String
        get() = coreVersionName

    @Volatile
    private var updateStateNow: UpdateState = UpdateState.Idle

    override val updateState: UpdateState
        get() = updateStateNow

    private var updateChecking = false
    private var updateSheet: UpdateSheet? = null

    private val handler = Handler(Looper.getMainLooper())
    private val operations = Executors.newFixedThreadPool(3)

    @Volatile
    private var pollInFlight = false

    @Volatile
    private var pollPending = false
    private var syncingCa = false
    private val caCallbacks = ArrayList<() -> Unit>()
    private var caSheet: CaSetupSheet? = null
    private var pendingCaWrite: PendingCaWrite? = null
    private var awaitingCaInstall = false
    private var reopenCaSheet = false
    private var startAfterCaInstall = false
    private var starting = false
    private var pendingToggle = false
    private var lastAccelToggle = 0L
    private var exporting = false
    private var catalogsRefreshing = false
    private var diagnosingNow = false
    private var logLoading = false
    private var diagnosticsExporting = false
    private var configSaving = false
    private var exportingSitesNow = false
    private var importingSitesNow = false
    private var autoStartPending = false

    private var autoStartUserInitiated = false

    /** The launch-time resume runs once per Activity, not on every onResume. */
    private var autoStartAttempted = false
    private var guideShown = false

    /** The revoked-grant prompt is offered once per process. */
    private var consentPrompted = false
    private var pendingVpnStart = false
    @Volatile private var staleProxyChecked = false
    private var tab = 0

    /** One sheet instance for this activity; show() is idempotent. */
    private val appsScopeSheet: AppsScopeSheet by lazy {
        AppsScopeSheet(this, this)
    }

    private enum class CaWriteKind { INSTALL, BACKUP }

    private data class PendingCaWrite(
        val der: ByteArray,
        val kind: CaWriteKind,
        val suggestedName: String,
        val openSettings: Boolean,
    )

    private lateinit var topBar: TopBar
    private lateinit var screenHost: FrameLayout
    private lateinit var nav: BottomNav
    private lateinit var home: HomeScreen
    private lateinit var sites: SitesScreen
    private lateinit var settings: SettingsScreen
    private lateinit var screens: Array<View>

    private val pollTask = object : Runnable {
        override fun run() {
            pollOnce()
            handler.postDelayed(this, 1500L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        lastCaExportName = Prefs.caExportName(this)
        awaitingCaInstall = Prefs.awaitingCaInstall(this)
        Prefs.seedScope(this)
        appVersionName = runCatching {
            packageManager.getPackageInfo(packageName, 0).versionName
        }.getOrNull().orEmpty().ifEmpty { "0.0.0" }
        coreVersionName = runCatching { Native.version() }.getOrDefault("")
        buildShell()
        edgeToEdge()
        buildScreens()
        restoreKnownUpdate()
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        if (intent?.getBooleanExtra("stop", false) == true) {
            intent.removeExtra("stop")
            stopAcceleration()
            return
        }
        val tileStart = intent?.getBooleanExtra("tile_start", false) == true
        if (tileStart) intent.removeExtra("tile_start")
        autoStartPending = intent?.getBooleanExtra("start", false) == true || tileStart
        if (tileStart) autoStartUserInitiated = true
        val url = intent?.getStringExtra("url")
        if (!url.isNullOrEmpty()) {
            handler.postDelayed({ openUrl(url) }, 1200L)
        }
        if (tileStart && resumed) {
            syncCaTrust {
                if (resumed) maybeAutoStart()
            }
        }
    }

    private fun buildShell() {
        val root = FrameLayout(this)
        root.addView(BackdropView(this), FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT
        ))

        val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        topBar = TopBar(this).apply { padTopForSystemBars() }
        column.addView(topBar, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        screenHost = FrameLayout(this)
        column.addView(screenHost, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            0,
            1f
        ))

        nav = BottomNav(this)
        nav.onSelected = { setTab(it) }
        // A sibling of the screen host, not an overlay: overlaid, the gesture
        // strip below the bar showed the screen scrolling underneath.
        val navWrap = FrameLayout(this).apply {
            setBackgroundColor(Palette.SURFACE)
            padBottomForSystemBars()
        }
        navWrap.addView(nav, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            dp(72f)
        ))
        column.addView(navWrap, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        root.addView(column, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT
        ))

        setContentView(root)
    }

    private fun buildScreens() {
        home = HomeScreen(this, this)
        sites = SitesScreen(this, this)
        settings = SettingsScreen(this, this)
        screens = arrayOf(home.view, sites.view, settings.view)
        screens.forEach { screen ->
            screen.visibility = View.GONE
            screenHost.addView(screen, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            ))
        }
        screens[0].visibility = View.VISIBLE
        nav.select(0, false)
        updateTopBar()
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        syncCaTrust {
            if (!resumed) return@syncCaTrust
            maybeAutoStart()
            afterCaSync()
        }
        handler.removeCallbacks(pollTask)
        handler.post(pollTask)
        handler.post {
            if (!resumed) return@post
            maybeShowGuide()
            maybeAutoCheckUpdate()
        }
    }

    override fun onPause() {
        resumed = false
        handler.removeCallbacks(pollTask)
        super.onPause()
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        operations.shutdown()
        super.onDestroy()
    }

    @Deprecated("Deprecated in Android 13, kept for API 26-32")
    override fun onBackPressed() {
        if (tab != 0) {
            setTab(0)
        } else {
            super.onBackPressed()
        }
    }

    private fun maybeShowGuide() {
        if (guideShown || Prefs.guideDone(this) || isFinishing || isDestroyed) return
        if (autoStartPending) return
        if (caSheet?.isShowing() == true) return
        guideShown = true
        showModeSheet(guide = true)
    }

    private fun maybeAutoStart() {
        // An explicit "start" request always wins, even from a warm Activity.
        if (autoStartPending) {
            autoStartPending = false
            autoStartAttempted = true
            resumeDesired()
            return
        }
        // desired_running is the user's own last choice, so every resume
        // reconciles it against reality. A warm Activity outlives a service the
        // system stopped from outside (another VPN took over, the process was
        // frozen), and nothing else would notice the tunnel is gone.
        if (!Prefs.desired(this)) return
        // A refused consent dialog must not reopen on the next resume.
        if (consentPrompted) return
        // The CA sheet is pushed once; the home screen already explains the rest.
        if (Prefs.mode(this) != Prefs.MODE_TUN && !userCaTrusted && autoStartAttempted) return
        autoStartAttempted = true
        resumeDesired()
    }

    /** Starts whatever [Prefs.desired] says should be running, CA permitting. */
    private fun resumeDesired() {
        val userInitiated = autoStartUserInitiated
        autoStartUserInitiated = false
        if (Prefs.mode(this) != Prefs.MODE_TUN && !userCaTrusted) {
            startAfterCaInstall = true
            openCaSetup()
            return
        }
        startAcceleration(userInitiated)
    }

    // -- polling -------------------------------------------------------------

    private fun pollOnce() {
        if (pollInFlight) {
            // A write just finished and asked for a fresh snapshot while an
            // older poll is still reading. Dropping it would leave the UI
            // showing pre-save values, so replay once the current poll lands.
            pollPending = true
            return
        }
        pollInFlight = true
        operations.execute {
            val snapshot = readSnapshot()
            pollInFlight = false
            handler.post {
                if (isFinishing || isDestroyed) return@post
                if (!shouldAdopt(snapshot)) return@post
                val parsed = snapshot.data
                data = parsed
                if (parsed.running) starting = false
                if (!staleProxyChecked) {
                    staleProxyChecked = true
                    if (LegacyProxy.isOurs(this, parsed.port)) {
                        val cleared = LegacyProxy.clearIfOurs(this, parsed.port)
                        showSnack(
                            if (cleared) "已清除旧的系统代理设置" else "检测到旧系统代理，请手动清除",
                            error = !cleared
                        )
                    }
                }
                if (resumed) caSheet?.refresh()
                render()
            }
            if (pollPending) {
                pollPending = false
                pollOnce()
            }
        }
    }

    private fun render() {
        if (!::home.isInitialized) return
        home.refresh(data)
        when (tab) {
            1 -> sites.refresh(data)
            2 -> settings.refresh(data)
        }
        nav.setBadge(1, data.failedDomains > 0)
        if (tab == 1) updateTopBar()
    }

    private fun updateTopBar() {
        when (tab) {
            1 -> topBar.setScreen(
                "站点",
                if (probeInFlight) "正在检测全部域名"
                else "${data.siteCount} 个站点 · ${data.enabledSites} 个启用",
                "检测" to { runProbeSweep() },
                "添加" to { openEditor(null) }
            )
            2 -> topBar.setScreen("设置")
            else -> topBar.setScreen("hakimi")
        }
    }

    private fun refreshNow() {
        pollOnce()
    }

    private data class Snapshot(val status: String, val config: String, val data: CoreData)

    private fun readSnapshot(): Snapshot {
        val status = runCatching { Native.status() }.getOrDefault("")
        val config = runCatching { Native.config() }.getOrDefault("")
        val parsed = runCatching { CoreParser.parse(status, config, userCaTrusted) }
            .getOrDefault(data)
        return Snapshot(status, config, parsed)
    }

    /** A failed FFI read must not wipe the last good snapshot. */
    private fun shouldAdopt(snapshot: Snapshot): Boolean {
        if (data.siteCount == 0) return true
        if ((snapshot.status.isEmpty() || snapshot.config.isEmpty())) return false
        if (snapshot.data.siteCount == 0 && snapshot.status.contains("\"error\"")) return false
        return true
    }

    /** Reload the full snapshot after a write; [data] has a single parse path. */
    private fun applySavedConfig() {
        val snapshot = readSnapshot()
        if (shouldAdopt(snapshot)) data = snapshot.data
    }

    override fun setTab(index: Int) {
        val nextIndex = index.coerceIn(0, screens.lastIndex)
        if (nextIndex == tab && screens[nextIndex].visibility == View.VISIBLE) {
            nav.select(nextIndex, false)
            return
        }
        val previous = screens[tab]
        val next = screens[nextIndex]
        if (previous !== next) {
            previous.animate().alpha(0f).translationY(dp(8f).toFloat()).setDuration(150L)
                .withEndAction { previous.visibility = View.GONE }.start()
            next.animate().cancel()
            next.alpha = 0f
            next.translationY = dp(12f).toFloat()
            next.visibility = View.VISIBLE
            next.animate().alpha(1f).translationY(0f).setDuration(230L).start()
        }
        tab = nextIndex
        nav.select(nextIndex, false)
        updateTopBar()
        when (nextIndex) {
            1 -> sites.refresh(data)
            2 -> settings.refresh(data)
        }
    }

    // -- acceleration --------------------------------------------------------

    override fun toggleAcceleration() {
        if (!caChecked) {
            // A tap right after launch lands before the CA probe returns; keep it
            // instead of dropping it, syncCaTrust replays it once the state is known.
            pendingToggle = true
            showSnack("正在检查环境，稍候自动开始")
            return
        }
        val now = SystemClock.elapsedRealtime()
        if (now - lastAccelToggle < 800L) return
        lastAccelToggle = now
        if (data.running || vpnActive()) stopAcceleration() else startAcceleration(true)
    }

    private fun isVpnMode(mode: String = Prefs.mode(this)): Boolean =
        mode == Prefs.MODE_VPN || mode == Prefs.MODE_TUN

    private fun vpnServiceClass(): Class<*> =
        if (Prefs.mode(this) == Prefs.MODE_TUN) TunService::class.java else HakimiVpnService::class.java

    private fun vpnActive(): Boolean =
        if (Prefs.mode(this) == Prefs.MODE_TUN) TunService.active else HakimiVpnService.active

    /**
     * @param userInitiated a tap on 开启, which may always reopen the consent
     * dialog; an automatic resume defers to [consentPrompted] instead.
     */
    private fun startAcceleration(userInitiated: Boolean = false) {
        // In VPN mode the tunnel is the goal, not a running core.
        val alreadyRunning = if (isVpnMode()) vpnActive() else data.running
        if (alreadyRunning || starting) return
        // TUN mode does not terminate TLS, so no CA installation is needed.
        if (Prefs.mode(this) != Prefs.MODE_TUN && !userCaTrusted) {
            startAfterCaInstall = true
            openCaSetup()
            return
        }
        startAfterCaInstall = false
        requestNotificationPermission()

        if (isVpnMode()) {
            val tun = Prefs.mode(this) == Prefs.MODE_TUN
            if (tun && !Prefs.tunSupported()) {
                showSnack("当前系统不支持 TUN 模式", error = true)
                return
            }
            if (!tun && !Prefs.vpnSupported()) {
                showSnack("当前系统不支持 VPN 模式", error = true)
                return
            }
            val consent = VpnService.prepare(this)
            if (consent != null) {
                // An automatic resume must not reopen a dialog the user already
                // refused; a deliberate tap always may.
                if (consentPrompted && !userInitiated) {
                    showSnack("VPN 授权已失效，请点「开启」重新授权", error = true)
                    return
                }
                consentPrompted = true
                pendingVpnStart = true
                startActivityForResult(consent, REQUEST_VPN)
                return
            }
            launchVpn()
            return
        }

        starting = true
        render()
        try {
            startServiceCompat(
                Intent(this, ProxyService::class.java).setAction(ProxyService.ACTION_START)
            )
            showSnack("正在启动本地核心…")
        } catch (error: Throwable) {
            starting = false
            render()
            showSnack("启动失败：${error.message}", error = true)
            return
        }
        watchdogStart()
        refreshNow()
    }

    private fun launchVpn() {
        starting = true
        render()
        try {
            startServiceCompat(
                Intent(this, vpnServiceClass()).setAction(
                    if (Prefs.mode(this) == Prefs.MODE_TUN) TunService.ACTION_START
                    else HakimiVpnService.ACTION_START
                )
            )
            showSnack(if (Prefs.mode(this) == Prefs.MODE_TUN) "正在建立 TUN 透明代理…" else "正在建立 VPN…")
        } catch (error: Throwable) {
            starting = false
            render()
            showSnack("VPN 启动失败：${error.message}", error = true)
            return
        }
        watchdogStart()
        refreshNow()
    }

    /** startForegroundService needs API 26; older devices fall back to startService. */
    private fun startServiceCompat(intent: Intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun watchdogStart() {
        handler.postDelayed({
            if (isFinishing) return@postDelayed
            if (starting && !data.running && !vpnActive()) {
                val message = runCatching { Native.lastError() }.getOrDefault("")
                showSnack(message.ifEmpty { "启动超时，请查看运行日志" }, error = true)
            }
            if (starting) starting = false
            refreshNow()
        }, 8_000L)
    }

    private fun stopAcceleration() {
        starting = false
        startAfterCaInstall = false
        if (isVpnMode()) {
            if (Prefs.mode(this) == Prefs.MODE_VPN && Prefs.systemAlwaysOn(this)) {
                showAlwaysOnStop()
                return
            }
            try {
                startService(
                    Intent(this, vpnServiceClass()).setAction(
                        if (Prefs.mode(this) == Prefs.MODE_TUN) TunService.ACTION_STOP
                        else HakimiVpnService.ACTION_STOP
                    )
                )
                showSnack(if (Prefs.mode(this) == Prefs.MODE_TUN) "正在停止 TUN…" else "正在停止 VPN…")
            } catch (error: Throwable) {
                showSnack("停止失败：${error.message}", error = true)
            }
        } else {
            try {
                startService(
                    Intent(this, ProxyService::class.java).setAction(ProxyService.ACTION_STOP)
                )
                showSnack("已停止加速")
            } catch (error: Throwable) {
                showSnack("停止失败：${error.message}", error = true)
            }
        }
        handler.postDelayed({
            if (isFinishing || isDestroyed) return@postDelayed
            data = data.copy(running = false, listen = "")
            render()
            refreshNow()
        }, 700L)
    }

    private fun showAlwaysOnStop() {
        Sheets.confirm(
            this,
            "始终开启已启用",
            "系统会在后台恢复 hakimi VPN。请先在系统 VPN 设置中关闭「始终开启」，再停止加速。",
            "打开 VPN 设置"
        ) {
            openVpnSettings()
        }
    }

    override fun chooseMode() {
        showModeSheet(guide = false)
    }

    private fun showModeSheet(guide: Boolean) {
        val current = Prefs.mode(this)
        val sheet = Sheet(
            this,
            if (guide) "选择接管模式" else "运行模式",
            if (guide) "先选一个适合你的方式" else "选择加速方式"
        )
        if (guide) {
            sheet.setDismissOnOutside(false)
            sheet.setCancelable(false)
            sheet.add(text(
                "TUN 可能影响其他应用，建议设置接管范围。",
                12f,
                Palette.TEXT_2
            ).apply { setLineSpacing(dp(4f).toFloat(), 1f) })
            sheet.space(8f)
            sheet.setOnDismissListener { Prefs.setGuideDone(this, true) }
        }
        sheet.add(modeOption(
            "浏览器 · 本地代理",
            "手动配置代理地址",
            null,
            current == Prefs.MODE_PROXY
        ) {
            sheet.dismiss()
            applyMode(Prefs.MODE_PROXY)
        })
        if (Prefs.vpnSupported()) {
            sheet.add(divider(), LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1f)
            ))
            sheet.add(modeOption(
                "浏览器 · VPN",
                "系统代理 · 需证书",
                "10+",
                current == Prefs.MODE_VPN
            ) {
                sheet.dismiss()
                applyMode(Prefs.MODE_VPN)
            })
        }
        if (Prefs.tunSupported()) {
            sheet.add(divider(), LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(1f)
            ))
            sheet.add(modeOption(
                "应用 · TUN",
                "透明接管 · 无需证书",
                "8+ · 测试",
                current == Prefs.MODE_TUN
            ) {
                sheet.dismiss()
                applyMode(Prefs.MODE_TUN)
            })
        }
        sheet.show()
    }

    private fun modeOption(
        title: String,
        subtitle: String,
        badge: String?,
        selected: Boolean,
        action: () -> Unit,
    ): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(4f), dp(14f), dp(4f), dp(14f))
            background = selectableBackground()
        }
        val texts = column()
        val titleRow = row()
        titleRow.addView(text(title, 14.5f, Palette.TEXT, medium = true))
        if (badge != null) {
            titleRow.addView(text(badge, 9f, Palette.MUTED).apply {
                setPadding(dp(5f), 0, 0, 0)
            })
        }
        texts.addView(titleRow)
        texts.addView(text(subtitle, 11.5f, Palette.MUTED).apply {
            setPadding(0, dp(3f), 0, 0)
        })
        row.addView(texts, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(text(if (selected) "✓" else "", 18f, Palette.ACCENT, medium = true).apply {
            gravity = Gravity.CENTER
            setPadding(dp(10f), 0, dp(4f), 0)
        })
        row.clickOnce { action() }
        return row
    }

    private fun divider(): View = View(this).apply {
        setBackgroundColor(Palette.BORDER)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            dp(1f)
        )
    }

    private fun applyMode(mode: String) {
        if (mode == Prefs.mode(this)) {
            render()
            return
        }
        if (mode == Prefs.MODE_VPN) {
            if (!Prefs.vpnSupported()) {
                Sheets.info(this, "VPN 模式", "当前系统不支持 VPN 模式。")
                return
            }
            if (!userCaTrusted) {
                openCaSetup()
                return
            }
        } else if (mode == Prefs.MODE_TUN) {
            if (!Prefs.tunSupported()) {
                Sheets.info(this, "TUN 模式", "当前系统不支持 TUN 模式。")
                return
            }
        } else if (Prefs.systemAlwaysOn(this)) {
            Sheets.confirm(
                this,
                "始终开启已启用",
                "请先在系统 VPN 设置中关闭「始终开启」，再切换到本地代理。",
                "打开 VPN 设置"
            ) {
                openVpnSettings()
            }
            return
        }

        if (data.running || vpnActive()) {
            Sheets.confirm(
                this,
                "切换运行模式",
                "切换会短暂中断当前加速。",
                "切换"
            ) {
                switchMode(mode)
            }
            return
        }

        Prefs.setMode(this, mode)
        showSnack(when (mode) {
            Prefs.MODE_VPN -> "已切换到 VPN 模式"
            Prefs.MODE_TUN -> "已切换到 TUN 透明模式"
            else -> "已切换到本地代理"
        })
        render()
    }

    private fun switchMode(mode: String) {
        val old = Prefs.mode(this)
        when (old) {
            Prefs.MODE_VPN -> startService(
                Intent(this, HakimiVpnService::class.java).setAction(HakimiVpnService.ACTION_STOP)
            )
            Prefs.MODE_TUN -> startService(
                Intent(this, TunService::class.java).setAction(TunService.ACTION_STOP)
            )
            else -> startService(
                Intent(this, ProxyService::class.java).setAction(ProxyService.ACTION_STOP)
            )
        }
        Prefs.setMode(this, mode)
        starting = false
        waitForStop(0) {
            data = data.copy(running = false, listen = "")
            render()
            startAcceleration(true)
        }
    }

    private fun waitForStop(attempt: Int, then: () -> Unit) {
        val busy = runCatching { Native.isProxyRunning() }.getOrDefault(false) ||
            HakimiVpnService.active || TunService.active
        if (busy && attempt < 30) {
            handler.postDelayed({ waitForStop(attempt + 1, then) }, 150L)
        } else {
            then()
        }
    }

    override fun chooseAppScope() {
        appsScopeSheet.show()
    }

    override fun onAppScopeChanged() {
        if (isVpnMode() && (vpnActive() || data.running)) {
            showSnack("正在应用设置…")
            startService(
                Intent(this, vpnServiceClass()).setAction(
                    if (Prefs.mode(this) == Prefs.MODE_TUN) TunService.ACTION_STOP
                    else HakimiVpnService.ACTION_STOP
                )
            )
            waitForStop(0) {
                data = data.copy(running = false, listen = "")
                render()
                startAcceleration(true)
            }
        } else {
            render()
        }
    }

    override fun openVpnSettings() {
        try {
            startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        } catch (_: Throwable) {
            try {
                startActivity(
                    Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.parse("package:$packageName")
                    )
                )
            } catch (error: Throwable) {
                showSnack("无法打开系统设置：${error.message}", error = true)
            }
        }
    }

    override fun requestBatteryExemption() {
        val power = getSystemService(PowerManager::class.java)
        if (power?.isIgnoringBatteryOptimizations(packageName) == true) {
            showSnack("已允许后台运行")
            return
        }
        try {
            startActivity(
                Intent(
                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:$packageName")
                )
            )
        } catch (_: Throwable) {
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (error: Throwable) {
                showSnack("无法打开电池优化设置：${error.message}", error = true)
            }
        }
    }

    // -- sites ---------------------------------------------------------------

    override fun setGroupEnabled(id: String, enabled: Boolean) {
        operations.execute {
            val ok = runCatching { Native.setGroupEnabled(id, enabled) }.getOrDefault(false)
            val error = if (ok) "" else runCatching { Native.lastError() }.getOrDefault("")
            handler.post {
                if (!ok) {
                    showSnack(error.ifEmpty { "更新站点失败" }, error = true)
                } else {
                    applySavedConfig()
                    render()
                }
                refreshNow()
            }
        }
    }

    // The mirror has no separate boolean: the source URL doubles as the switch,
    // so on restores the built-in list URL and off clears it.
    override fun setDownloadMirror(enabled: Boolean) {
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        val next = runCatching { JSONObject(data.configJson.toString()) }.getOrNull()
        if (next == null) {
            showSnack("配置尚未就绪", error = true)
            return
        }
        val source = if (enabled) defaultMirrorSource() else ""
        if (enabled && source.isEmpty()) {
            showSnack("无法读取默认镜像列表地址，请在「镜像列表」中手动填写", error = true)
            return
        }
        downloadForWrite(next).put("mirrorSource", source)
        applyConfig(next) { ok, error ->
            when {
                !ok -> showSnack(error ?: "保存失败", error = true)
                enabled -> showSnack("镜像加速已开启")
                else -> showSnack("镜像加速已关闭")
            }
        }
    }

    override fun setDownloadEnabled(enabled: Boolean) {
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        val next = runCatching { JSONObject(data.configJson.toString()) }.getOrNull()
        if (next == null) {
            showSnack("配置尚未就绪", error = true)
            return
        }
        downloadForWrite(next).put("enabled", enabled)
        applyConfig(next) { ok, error ->
            when {
                !ok -> showSnack(error ?: "保存失败", error = true)
                enabled -> showSnack("分段下载已开启")
                else -> showSnack("分段下载已关闭")
            }
        }
    }

    override fun setPrewarmEnabled(enabled: Boolean) {
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        val next = runCatching { JSONObject(data.configJson.toString()) }.getOrNull()
        if (next == null) {
            showSnack("配置尚未就绪", error = true)
            return
        }
        val advanced = next.optJSONObject("advanced") ?: JSONObject().also {
            next.put("advanced", it)
        }
        advanced.put("prewarmEnabled", enabled)
        applyConfig(next) { ok, error ->
            showSnack(if (ok) "设置已保存" else (error ?: "保存失败"), error = !ok)
        }
    }

    override fun setTunDecoySni(enabled: Boolean) {
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        val current = data.configJson.optJSONObject("advanced")
            ?.optBoolean("tunDecoySni", false)
            ?: false
        if (current == enabled) return
        val next = runCatching { JSONObject(data.configJson.toString()) }.getOrNull()
        if (next == null) {
            showSnack("配置尚未就绪", error = true)
            return
        }
        val advanced = next.optJSONObject("advanced") ?: JSONObject().also {
            next.put("advanced", it)
        }
        advanced.put("tunDecoySni", enabled)
        applyConfig(next) { ok, error ->
            when {
                !ok -> showSnack(error ?: "保存失败", error = true)
                enabled -> showSnack("已切换 TUN SNI 伪装")
                else -> showSnack("已切换 TUN SNI 分片")
            }
        }
    }

    override fun setDownloadSegments(segments: Int) {
        if (segments !in 2..8) {
            showSnack("下载线程需在 2–8 之间", error = true)
            return
        }
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        val next = runCatching { JSONObject(data.configJson.toString()) }.getOrNull()
        if (next == null) {
            showSnack("配置尚未就绪", error = true)
            return
        }
        downloadForWrite(next).put("segments", segments)
        applyConfig(next) { ok, error ->
            showSnack(if (ok) "设置已保存" else (error ?: "保存失败"), error = !ok)
        }
    }

    /// A config written while the download fields all matched the defaults
    /// omits `advanced.download`; the switch and the stepper create the
    /// section on first write instead of refusing with "配置尚未就绪".
    private fun downloadForWrite(next: JSONObject): JSONObject {
        val advanced = next.optJSONObject("advanced") ?: JSONObject().also {
            next.put("advanced", it)
        }
        return advanced.optJSONObject("download") ?: JSONObject().also {
            advanced.put("download", it)
        }
    }

    private fun defaultMirrorSource(): String = runCatching {
        JSONObject(Native.defaultCatalogUrls()).optString("mirror")
    }.getOrDefault("")

    override fun saveGroup(group: JSONObject, isNew: Boolean, done: (Boolean, String?) -> Unit) {
        operations.execute {
            val ok = runCatching { Native.upsertGroup(group.toString()) }.getOrDefault(false)
            val error = if (ok) null else runCatching { Native.lastError() }.getOrDefault("")
            handler.post {
                if (ok) {
                    showSnack(if (isNew) "站点已添加" else "站点已保存")
                    applySavedConfig()
                    render()
                    refreshNow()
                }
                done(ok, error?.ifEmpty { "保存失败" })
            }
        }
    }

    override fun deleteGroup(id: String, done: (Boolean, String?) -> Unit) {
        operations.execute {
            val ok = runCatching { Native.removeGroup(id) }.getOrDefault(false)
            val error = if (ok) null else runCatching { Native.lastError() }.getOrDefault("")
            handler.post {
                if (ok) {
                    showSnack("站点已删除")
                    applySavedConfig()
                    render()
                    refreshNow()
                }
                done(ok, error?.ifEmpty { "删除失败" })
            }
        }
    }

    override fun openUserIps(domain: String?) {
        UserIpsPage(this, this, domain).show()
    }

    override fun openSite(id: String) {
        val site = data.site(id) ?: return
        SiteDetailSheet(this, this, site).show()
    }

    override fun openEditor(id: String?) {
        val site = id?.let { data.site(it) }
        showEditor(site)
    }

    private fun showEditor(site: SiteInfo?) {
        SiteEditorSheet(this, this, site).show()
    }

    // -- probing and diagnostics --------------------------------------------

    override fun runProbeSweep() {
        if (probeInFlight) return
        probeInFlight = true
        updateTopBar()
        sites.refresh(data)
        showSnack("正在检测全部站点…")
        operations.execute {
            val ok = runCatching { Native.probeSweep() }.getOrDefault(false)
            val error = if (ok) "" else runCatching { Native.lastError() }.getOrDefault("")
            handler.post {
                probeInFlight = false
                updateTopBar()
                showSnack(
                    if (ok) "检测完成" else error.ifEmpty { "检测失败" },
                    error = !ok
                )
                refreshNow()
            }
        }
    }

    override fun diagnosePrompt() {
        if (diagnosingNow) {
            showSnack("正在诊断，请稍候")
            return
        }
        Sheets.input(
            this,
            "域名诊断",
            "探测该域名的 IP、TLS 策略与完整尝试记录",
            "",
            "例如 www.pixiv.net"
        ) { domain ->
            runDiagnose(domain) { outcome ->
                DiagnoseResultSheet(this, this, outcome).show()
            }
        }
    }

    override fun runDiagnose(domain: String, done: (DiagnoseOutcome) -> Unit) {
        if (diagnosingNow) {
            showSnack("正在诊断，请稍候")
            return
        }
        diagnosingNow = true
        showSnack("正在检测 $domain…")
        render()
        operations.execute {
            val raw = runCatching { Native.diagnose(domain) }.getOrDefault("")
            val obj = runCatching { JSONObject(raw) }.getOrNull()
            fun string(key: String): String {
                val value = obj?.opt(key) ?: return ""
                return if (value == JSONObject.NULL) "" else value.toString()
            }
            val latency = if (obj?.opt("latencyMs") == null || obj?.opt("latencyMs") == JSONObject.NULL) {
                null
            } else {
                obj?.optLong("latencyMs")
            }
            val error = string("error")
            val state = string("state").ifEmpty {
                if (error.isEmpty()) "unknown" else "failed"
            }
            val outcome = DiagnoseOutcome(
                ok = raw.isNotEmpty() && error.isEmpty() && state != "failed",
                domain = domain,
                state = state,
                latencyMs = latency,
                ip = string("ip"),
                tls = string("strategy"),
                error = error.ifEmpty { string("detail") },
                raw = raw,
            )
            handler.post {
                if (isFinishing || isDestroyed) return@post
                diagnosingNow = false
                render()
                done(outcome)
            }
        }
    }

    // -- settings ------------------------------------------------------------

    override fun editSetting(key: String, title: String, subtitle: String, value: String) {
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        if (key == "proxy.port" && (data.running || vpnActive())) {
            showSnack("请先停止加速，再修改本地端口", error = true)
            return
        }
        Sheets.input(
            this,
            title,
            subtitle,
            value,
            when (key) {
                "proxy.port" -> "8443"
                "advanced.imageRelays.pixiv.hosts" -> "i.pximg.net"
                "advanced.imageRelays.pixiv.paths" -> "/img-original/"
                "advanced.imageRelays.pixiv.userAgent" -> "留空则不覆盖"
                else -> "https://…"
            },
            numeric = key == "proxy.port",
            allowEmpty = key == "advanced.download.mirrorSource" ||
                key == "advanced.imageRelays.pixiv.paths" ||
                key == "advanced.imageRelays.pixiv.userAgent"
        ) { raw ->
            val next = runCatching { JSONObject(data.configJson.toString()) }.getOrNull()
            if (next == null) {
                showSnack("配置尚未就绪", error = true)
                return@input
            }
            // A not-yet-polled core answers with "{}" or an error object; the
            // sections below are then absent and getJSONObject would crash.
            val proxyObj = next.optJSONObject("proxy")
            val dohObj = next.optJSONObject("doh")
            val catalogsObj = next.optJSONObject("catalogs")
            if (proxyObj == null || dohObj == null || catalogsObj == null) {
                showSnack("配置尚未就绪", error = true)
                return@input
            }
            val changed = when (key) {
                "proxy.port" -> {
                    val port = raw.toIntOrNull()
                    if (port == null || port !in 1..65535) {
                        showSnack("端口必须是 1–65535 之间的数字", error = true)
                        false
                    } else {
                        proxyObj.put("port", port)
                        true
                    }
                }
                "doh.primary", "doh.fallback" -> {
                    val value = raw.trim()
                    if (value.isEmpty()) {
                        showSnack("DoH 地址不能为空", error = true)
                        false
                    } else if (!value.startsWith("https://", ignoreCase = true)) {
                        showSnack("DoH 地址必须以 https:// 开头", error = true)
                        false
                    } else {
                        dohObj.put(key.substringAfter('.'), value)
                        true
                    }
                }
                "catalogs.ip", "catalogs.doh" -> {
                    val value = raw.trim()
                    if (value.isNotEmpty() &&
                        !value.startsWith("http://") &&
                        !value.startsWith("https://")
                    ) {
                        showSnack("目录地址必须以 http:// 或 https:// 开头", error = true)
                        false
                    } else {
                        catalogsObj.put(key.substringAfter('.'), value)
                        true
                    }
                }
                // An empty value is the off switch, so it must be allowed here.
                "advanced.download.mirrorSource" -> {
                    val value = raw.trim()
                    if (value.isNotEmpty() &&
                        !value.startsWith("http://") &&
                        !value.startsWith("https://")
                    ) {
                        showSnack("镜像列表地址必须以 http:// 或 https:// 开头", error = true)
                        false
                    } else {
                        downloadForWrite(next).put("mirrorSource", value)
                        true
                    }
                }
                // Comma separated, the same shape the desktop field uses. An
                // empty list is allowed: it means no host gets its own
                // connections, which is a legitimate choice.
                "advanced.http1Hosts" -> {
                    val hosts = raw.split(',')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                    val advanced = next.optJSONObject("advanced")
                    if (advanced == null) {
                        showSnack("配置尚未就绪", error = true)
                        return@input
                    }
                    advanced.put("http1Hosts", JSONArray(hosts))
                    true
                }
                "advanced.imageRelays.pixiv.base",
                "advanced.imageRelays.pixiv.hosts",
                "advanced.imageRelays.pixiv.paths",
                "advanced.imageRelays.pixiv.userAgent" ->
                    editImageRelay(next, key.substringAfterLast('.'), raw)
                else -> false
            }
            if (changed) {
                applyConfig(next) { ok, error ->
                    showSnack(
                        if (ok) "设置已保存" else (error ?: "保存失败"),
                        error = !ok
                    )
                }
            }
        }
    }

    override fun setImageRelayFlag(field: String, value: Boolean) {
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        val next = runCatching { JSONObject(data.configJson.toString()) }.getOrNull()
        if (next == null) {
            showSnack("配置尚未就绪", error = true)
            return
        }
        val rule = imageRelayForWrite(next) ?: return
        rule.put(field, value)
        applyConfig(next) { ok, error ->
            showSnack(if (ok) "设置已保存" else (error ?: "保存失败"), error = !ok)
        }
    }

    /** The settings card owns the `pixiv` rule; hand-written rules stay untouched. */
    private fun imageRelayForWrite(next: JSONObject): JSONObject? {
        val advanced = next.optJSONObject("advanced")
        if (advanced == null) {
            showSnack("配置尚未就绪", error = true)
            return null
        }
        val relays = advanced.optJSONArray("imageRelays")
            ?: JSONArray().also { advanced.put("imageRelays", it) }
        for (index in 0 until relays.length()) {
            val rule = relays.optJSONObject(index) ?: continue
            if (rule.optString("id") == "pixiv") return rule
        }
        val shipped = runCatching { JSONObject(Native.defaultImageRelay()) }.getOrNull()
        if (shipped == null) {
            showSnack("无法读取默认中转规则", error = true)
            return null
        }
        shipped.put("enabled", false)
        relays.put(shipped)
        return shipped
    }

    private fun editImageRelay(next: JSONObject, field: String, raw: String): Boolean {
        val values = raw.split(',', '，')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val rule = imageRelayForWrite(next) ?: return false
        when (field) {
            "base" -> {
                val value = raw.trim()
                if (!value.startsWith("https://")) {
                    showSnack("中转地址必须以 https:// 开头", error = true)
                    return false
                }
                rule.put("base", value)
            }
            "hosts" -> {
                if (values.isEmpty()) {
                    showSnack("适用域名不能为空", error = true)
                    return false
                }
                if (values.size > 16) {
                    showSnack("最多 16 个域名", error = true)
                    return false
                }
                rule.put("hosts", JSONArray(values))
            }
            "paths" -> {
                if (values.size > 8) {
                    showSnack("最多 8 条路径", error = true)
                    return false
                }
                rule.put("paths", JSONArray(values))
            }
            "userAgent" -> rule.put(
                "userAgent",
                if (raw.isBlank()) JSONObject.NULL else raw.trim()
            )
            else -> return false
        }
        return true
    }

    override fun resetCatalogs() {
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        Sheets.confirm(
            this,
            "恢复默认目录",
            "IP 目录和 DoH 目录将恢复为内置的 Gitee 地址。",
            "恢复"
        ) {
            val defaults = runCatching { JSONObject(Native.defaultCatalogUrls()) }.getOrNull()
            val next = runCatching { JSONObject(data.configJson.toString()) }.getOrNull()
            if (defaults == null || next == null) {
                showSnack("配置尚未就绪", error = true)
                return@confirm
            }
            val ip = defaults.optString("ip")
            val doh = defaults.optString("doh")
            if (ip.isEmpty() || doh.isEmpty()) {
                showSnack("默认目录不可用", error = true)
                return@confirm
            }
            val catalogs = next.optJSONObject("catalogs")
            if (catalogs == null) {
                showSnack("配置尚未就绪", error = true)
                return@confirm
            }
            catalogs.put("ip", ip)
            catalogs.put("doh", doh)
            applyConfig(next) { ok, error ->
                if (ok) {
                    showSnack("目录已恢复默认")
                    refreshCatalogs()
                } else {
                    showSnack(error ?: "恢复失败", error = true)
                }
            }
        }
    }

    override fun applyConfig(next: JSONObject, done: (Boolean, String?) -> Unit) {
        if (configSaving) {
            done(false, "正在保存设置，请稍候")
            return
        }
        configSaving = true
        render()
        operations.execute {
            val ok = runCatching { Native.applyConfig(next.toString()) }.getOrDefault(false)
            val error = if (ok) null else runCatching { Native.lastError() }.getOrDefault("")
            handler.post {
                configSaving = false
                // Show the saved values immediately instead of waiting for the
                // next status poll to carry the new config back.
                if (ok) data = data.copy(configJson = next)
                render()
                if (ok) refreshNow()
                done(ok, error?.ifEmpty { "配置保存失败" })
            }
        }
    }

    override fun refreshCatalogs() {
        if (catalogsRefreshing) {
            showSnack("正在刷新远程目录…")
            return
        }
        catalogsRefreshing = true
        render()
        showSnack("正在刷新远程目录…")
        operations.execute {
            val raw = runCatching { Native.refreshCatalogs(true) }.getOrDefault("[]")
            var updated = false
            val errors = ArrayList<String>()
            try {
                val array = JSONArray(raw)
                for (index in 0 until array.length()) {
                    val item = array.optJSONObject(index) ?: continue
                    if (item.optBoolean("ok")) {
                        val report = item.optJSONObject("report")
                        if (report?.optBoolean("updated") == true) updated = true
                    } else {
                        errors += item.optString("error", "未知错误")
                    }
                }
            } catch (_: Throwable) {
                // Keep the generic failure message below.
            }
            handler.post {
                catalogsRefreshing = false
                render()
                when {
                    errors.isNotEmpty() -> showSnack(errors.first(), error = true)
                    updated -> showSnack("远程目录已更新")
                    else -> showSnack("目录已是最新")
                }
                refreshNow()
            }
        }
    }

    override fun showLog() {
        if (logLoading) {
            showSnack("正在读取日志，请稍候")
            return
        }
        logLoading = true
        render()
        operations.execute {
            val path = runCatching { Native.logPath() }.getOrDefault("")
            if (path.isEmpty()) {
                handler.post {
                    logLoading = false
                    render()
                    showSnack("日志尚未生成", error = true)
                }
                return@execute
            }
            val content = try {
                val file = File(path)
                if (!file.exists()) "" else {
                    RandomAccessFile(file, "r").use { random ->
                        val length = random.length()
                        val start = (length - 48_000L).coerceAtLeast(0L)
                        random.seek(start)
                        val bytes = ByteArray((length - start).toInt())
                        random.readFully(bytes)
                        String(bytes, Charsets.UTF_8)
                    }
                }
            } catch (error: Throwable) {
                "读取日志失败：$error"
            }
            handler.post {
                if (isFinishing || isDestroyed) return@post
                logLoading = false
                render()
                if (content.isEmpty()) {
                    showSnack("日志尚未生成", error = true)
                } else {
                    Sheets.monospace(this, "运行日志", path, content) { text ->
                        copy(text, "日志")
                    }
                }
            }
        }
    }

    override fun exportDiagnostics() {
        if (diagnosticsExporting) {
            showSnack("正在导出诊断包，请稍候")
            return
        }
        diagnosticsExporting = true
        render()
        operations.execute {
            val path = runCatching { Native.exportDiagnostics() }.getOrDefault("")
            val error = runCatching { Native.lastError() }.getOrDefault("")
            handler.post {
                diagnosticsExporting = false
                render()
                if (path.isEmpty()) {
                    showSnack(error.ifEmpty { "诊断包导出失败" }, error = true)
                } else {
                    copy(path, "诊断包路径")
                    showSnack("诊断包已导出：$path")
                }
            }
        }
    }

    // -- site / config transfer ------------------------------------------------

    override fun openExportSites() {
        if (isFinishing || isDestroyed) return
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        TransferSheets.export(this, this)
    }

    override fun openImportSites() {
        if (isFinishing || isDestroyed) return
        if (configSaving) {
            showSnack("正在保存设置，请稍候")
            return
        }
        TransferSheets.import(this, this)
    }

    override fun exportSites(
        ids: List<String>,
        includeNetwork: Boolean,
        done: (Boolean, String?) -> Unit,
    ) {
        if (exportingSitesNow) {
            done(false, "正在导出，请稍候")
            return
        }
        exportingSitesNow = true
        render()
        operations.execute {
            val text = runCatching { Native.exportSites(ids.joinToString(","), includeNetwork) }
                .getOrDefault("")
            val error = if (text.isEmpty()) {
                runCatching { Native.lastError() }.getOrDefault("").ifEmpty { "导出失败" }
            } else {
                null
            }
            handler.post {
                exportingSitesNow = false
                render()
                if (text.isEmpty()) {
                    done(false, error)
                } else {
                    getSystemService(ClipboardManager::class.java)
                        ?.setPrimaryClip(ClipData.newPlainText("hakimi-config", text))
                    showSnack(
                        if (ids.isEmpty()) {
                            "已复制网络设置到剪贴板"
                        } else {
                            "已复制 ${ids.size} 个站点到剪贴板" +
                                if (includeNetwork) "（含网络设置）" else ""
                        }
                    )
                    done(true, null)
                }
            }
        }
    }

    override fun importSites(text: String, done: (Boolean, String?) -> Unit) {
        if (importingSitesNow) {
            done(false, "正在导入，请稍候")
            return
        }
        importingSitesNow = true
        render()
        operations.execute {
            val raw = runCatching { Native.importSites(text) }.getOrDefault("")
            val error = if (raw.isEmpty()) {
                runCatching { Native.lastError() }.getOrDefault("").ifEmpty { "导入失败" }
            } else {
                null
            }
            handler.post {
                importingSitesNow = false
                if (raw.isEmpty()) {
                    render()
                    done(false, error)
                    return@post
                }
                val summary = runCatching { JSONObject(raw) }.getOrNull()
                val config = runCatching { JSONObject(Native.config()) }.getOrNull()
                if (config != null) data = data.copy(configJson = config)
                render()
                refreshNow()
                val total = (summary?.optInt("added") ?: 0) + (summary?.optInt("updated") ?: 0)
                val network = summary?.optBoolean("network") ?: false
                val message = when {
                    total == 0 && network -> "已替换网络设置"
                    network -> "已导入 $total 个站点，已替换网络设置"
                    else -> "已导入 $total 个站点"
                }
                if (network) {
                    // Apply a new catalog source now instead of at the next launch.
                    operations.execute { runCatching { Native.refreshCatalogs(false) } }
                }
                showSnack(message)
                done(true, null)
            }
        }
    }

    // -- certificate ---------------------------------------------------------

    override fun openCaSetup() {
        if (isFinishing || isDestroyed) return
        val current = caSheet
        if (current?.isShowing() == true) {
            current.refresh()
            return
        }
        caSheet = CaSetupSheet(this, this).also { it.show() }
    }

    override fun exportCaForInstall() = exportCa(openSettings = true)

    override fun saveCaForInstall() = exportCa(openSettings = false)

    override fun exportCaBackup() {
        if (exporting) return
        exporting = true
        operations.execute {
            val der = CaTrust.der(runCatching { Bootstrap.caPem(this) }.getOrDefault(""))
            handler.post {
                exporting = false
                if (der == null) {
                    showSnack("证书尚未准备好，请稍后重试", error = true)
                    return@post
                }
                val name = backupName()
                pendingCaWrite = PendingCaWrite(
                    der,
                    CaWriteKind.BACKUP,
                    name,
                    openSettings = false,
                )
                launchCaDocument(name)
            }
        }
    }

    /**
     * Writes the install copy. Android 10+ targets the single file in
     * Downloads; older systems (and MediaStore failures) use SAF. When
     * [openSettings] is true the security screen is opened right away and
     * [afterCaSync] checks the result on return.
     */
    private fun exportCa(openSettings: Boolean) {
        if (exporting) return
        exporting = true
        operations.execute {
            val pem = runCatching { Bootstrap.caPem(this) }.getOrDefault("")
            val der = CaTrust.der(pem)
            if (der == null) {
                handler.post {
                    exporting = false
                    showSnack("证书尚未准备好，请稍后重试", error = true)
                }
                return@execute
            }

            val saved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                try {
                    CaStore.saveToDownloads(contentResolver, packageName, der, caExportName)
                } catch (error: Throwable) {
                    Log.w(TAG, "saving CA to Downloads failed", error)
                    null
                }
            } else {
                null
            }

            handler.post {
                exporting = false
                if (saved == null) {
                    pendingCaWrite = PendingCaWrite(
                        der,
                        CaWriteKind.INSTALL,
                        CaStore.INSTALL_NAME,
                        openSettings,
                    )
                    launchCaDocument(CaStore.INSTALL_NAME)
                    return@post
                }
                lastCaExportName = saved
                Prefs.setCaExportName(this, saved)
                if (openSettings) {
                    awaitingCaInstall = true
                    Prefs.setAwaitingCaInstall(this, true)
                    caSheet?.dismiss()
                    caSheet = null
                    val opened = openSecuritySettings()
                    showSnack(
                        if (opened) "已保存到 $saved，请继续安装"
                        else "已保存到 $saved，请手动打开系统设置安装",
                        error = !opened,
                    )
                    if (!opened) {
                        awaitingCaInstall = false
                        Prefs.setAwaitingCaInstall(this, false)
                    }
                } else {
                    showSnack("已保存到 $saved")
                    if (!isFinishing && !isDestroyed) caSheet?.refresh()
                }
            }
        }
    }

    override fun recheckCa() {
        if (syncingCa) {
            showSnack("正在检查证书，请稍候")
            return
        }
        syncCaTrust {
            val trusted = userCaTrusted
            showSnack(
                if (trusted) "证书已安装并受信任"
                else "还没有检测到证书，请确认安装时选择的是「${caFileName()}」",
                error = !trusted,
            )
            caSheet?.refresh()
        }
    }

    override fun openCaInstallSettings() {
        if (isFinishing || isDestroyed) return
        awaitingCaInstall = true
        Prefs.setAwaitingCaInstall(this, true)
        caSheet?.dismiss()
        caSheet = null
        if (!openSecuritySettings()) {
            awaitingCaInstall = false
            Prefs.setAwaitingCaInstall(this, false)
            showSnack("无法打开系统设置，请手动进入安全设置", error = true)
        }
    }

    override fun openCaLockSettings() {
        if (isFinishing || isDestroyed) return
        caSheet?.dismiss()
        caSheet = null
        reopenCaSheet = true
        if (!openSecuritySettings()) {
            reopenCaSheet = false
            showSnack("无法打开系统设置，请手动设置锁屏", error = true)
        }
    }

    private fun openSecuritySettings(): Boolean {
        val intents = listOf(
            Intent(Settings.ACTION_SECURITY_SETTINGS),
            Intent(Settings.ACTION_SETTINGS),
        )
        for (intent in intents) {
            try {
                startActivity(intent)
                return true
            } catch (_: Throwable) {
            }
        }
        return false
    }

    /** Runs after every CA probe; closes the loop with the system installer. */
    private fun afterCaSync() {
        caSheet?.refresh()
        var installed = false
        if (awaitingCaInstall) {
            awaitingCaInstall = false
            Prefs.setAwaitingCaInstall(this, false)
            if (!userCaTrusted) {
                reopenCaSheet = false
                showSnack(
                    "还没有检测到证书，请确认安装时选择的是「${caFileName()}」",
                    error = true,
                )
                openCaSetup()
                return
            }
            installed = true
        }
        if (startAfterCaInstall && userCaTrusted) {
            startAfterCaInstall = false
            showSnack("证书已安装，正在开启加速")
            startAcceleration(true)
        } else if (installed) {
            showSnack("证书已安装，可以开始加速了")
        } else if (reopenCaSheet) {
            if (userCaTrusted) {
                showSnack("证书已安装，可以开始加速了")
            } else {
                openCaSetup()
            }
        }
        reopenCaSheet = false
    }

    private fun syncCaTrust(then: (() -> Unit)? = null) {
        if (then != null) caCallbacks += then
        if (syncingCa) return
        syncingCa = true
        operations.execute {
            val initialized = runCatching { Bootstrap.init(this) }.getOrDefault(false)
            val pem = runCatching { Bootstrap.caPem(this) }.getOrDefault("")
            val trust = CaTrust.trust(pem)
            val trusted = trust.user || trust.system
            Log.i(
                TAG,
                "ca init=$initialized user=${trust.user} system=${trust.system} pem=${pem.length}",
            )
            try {
                File(filesDir, "ca-store.txt").writeText(CaTrust.listTrusted())
            } catch (error: Throwable) {
                Log.w(TAG, "CA store dump failed", error)
            }
            runCatching { Native.setCaTrusted(trusted) }
            userCaTrusted = trusted
            handler.post {
                syncingCa = false
                caChecked = true
                if (isFinishing || isDestroyed) return@post
                if (data.userCaTrusted != trusted) {
                    data = data.copy(userCaTrusted = trusted)
                }
                if (!resumed) {
                    pendingToggle = false
                    caCallbacks.clear()
                    return@post
                }
                render()
                caSheet?.refresh()
                val callbacks = caCallbacks.toList()
                caCallbacks.clear()
                callbacks.forEach { callback ->
                    runCatching { callback() }
                }
                if (pendingToggle) {
                    pendingToggle = false
                    toggleAcceleration()
                }
                refreshNow()
            }
        }
    }

    private fun backupName(): String =
        "hakimi-ca-${SimpleDateFormat("yyyyMMdd", Locale.US).format(Date())}.crt"

    private fun caFileName(): String = caExportName.ifEmpty { CaStore.INSTALL_NAME }

    private fun launchCaDocument(name: String) {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_TITLE, name)
            runCatching {
                putExtra(
                    DocumentsContract.EXTRA_INITIAL_URI,
                    DocumentsContract.buildRootUri(
                        "com.android.externalstorage.documents",
                        "downloads",
                    ),
                )
            }
        }
        try {
            startActivityForResult(intent, REQUEST_SAVE_CA)
        } catch (error: Throwable) {
            pendingCaWrite = null
            exporting = false
            showSnack("无法打开文件选择器：$error", error = true)
        }
    }

    @Deprecated("Deprecated in API 30")
    override fun onActivityResult(requestCode: Int, resultCode: Int, result: Intent?) {
        super.onActivityResult(requestCode, resultCode, result)
        if (requestCode == REQUEST_VPN) {
            val pending = pendingVpnStart
            pendingVpnStart = false
            if (resultCode == RESULT_OK && pending) {
                HakimiVpnService.needsConsent = false
                consentPrompted = false
                launchVpn()
            } else {
                showSnack("未授权 VPN", error = true)
            }
            return
        }
        if (requestCode != REQUEST_SAVE_CA) return
        val pending = pendingCaWrite
        val uri = if (resultCode == RESULT_OK) result?.data else null
        if (pending == null || uri == null) {
            pendingCaWrite = null
            exporting = false
            return
        }
        operations.execute {
            val ok = CaStore.writeDocument(contentResolver, uri, pending.der)
            val name = CaStore.displayName(contentResolver, uri)
                .ifEmpty { pending.suggestedName }
            handler.post {
                pendingCaWrite = null
                exporting = false
                if (!ok) {
                    showSnack("保存证书失败", error = true)
                    return@post
                }
                if (pending.kind == CaWriteKind.BACKUP) {
                    showSnack("证书备份已保存：$name")
                    return@post
                }
                lastCaExportName = name
                Prefs.setCaExportName(this, name)
                if (!pending.openSettings) {
                    showSnack("已保存到 $name")
                    if (!isFinishing && !isDestroyed) caSheet?.refresh()
                    return@post
                }
                awaitingCaInstall = true
                Prefs.setAwaitingCaInstall(this, true)
                caSheet?.dismiss()
                caSheet = null
                val opened = openSecuritySettings()
                showSnack(
                    if (opened) "已保存到 $name，请继续安装"
                    else "已保存到 $name，请手动打开系统设置安装",
                    error = !opened,
                )
                if (!opened) {
                    awaitingCaInstall = false
                    Prefs.setAwaitingCaInstall(this, false)
                }
            }
        }
    }

    // -- updates -------------------------------------------------------------

    /** Restores an update found before the process last exited, without a network call. */
    private fun restoreKnownUpdate() {
        val latest = Prefs.updateLatest(this)
        if (latest.isEmpty()) return
        if (AppVersion.isNewer(latest, appVersionName)) {
            updateStateNow = UpdateState.Available(
                UpdateInfo(latest, UpdateChecker.RELEASES_URL)
            )
            nav.setBadge(2, true)
        } else {
            // This install already caught up; drop the stale marker.
            Prefs.setUpdateLatest(this, "")
        }
    }

    private fun maybeAutoCheckUpdate() {
        val last = Prefs.updateCheckedAt(this)
        val elapsed = System.currentTimeMillis() - last
        if (last > 0 && elapsed in 0 until UPDATE_INTERVAL_MS) return
        checkUpdate(manual = false)
    }

    override fun checkUpdate(manual: Boolean) {
        if (updateChecking) {
            if (manual) showSnack("正在检查更新，请稍候")
            return
        }
        updateChecking = true
        updateStateNow = UpdateState.Checking
        if (manual) showSnack("正在检查更新…")
        render()

        operations.execute {
            val result = runCatching { UpdateChecker.check(appVersionName) }
            handler.post {
                if (isFinishing || isDestroyed) return@post
                updateChecking = false
                Prefs.setUpdateCheckedAt(this, System.currentTimeMillis())
                var available: UpdateInfo? = null
                updateStateNow = result.fold(
                    onSuccess = { outcome ->
                        when (outcome) {
                            is UpdateChecker.Result.Newer -> {
                                available = outcome.info
                                Prefs.setUpdateLatest(this, outcome.info.version)
                                UpdateState.Available(outcome.info)
                            }
                            UpdateChecker.Result.UpToDate -> {
                                Prefs.setUpdateLatest(this, "")
                                UpdateState.UpToDate
                            }
                        }
                    },
                    onFailure = { error ->
                        Log.w(TAG, "update check failed", error)
                        UpdateState.Failed
                    },
                )
                nav.setBadge(2, available != null)
                render()
                val info = available
                when {
                    info != null -> {
                        if (manual) {
                            // The sheet already announced it; don't repeat it
                            // as a toast on the next automatic check.
                            Prefs.setUpdateNotified(this, info.version)
                            showUpdateSheet()
                        } else {
                            notifyUpdateOnce(info)
                        }
                    }
                    manual && updateStateNow == UpdateState.UpToDate -> {
                        showSnack("已是最新版本 $appVersionName")
                    }
                    manual && updateStateNow == UpdateState.Failed -> {
                        showSnack("检查更新失败，请稍后再试", error = true)
                    }
                }
            }
        }
    }

    /** The automatic check announces a version only once. */
    private fun notifyUpdateOnce(info: UpdateInfo) {
        if (Prefs.updateNotified(this) == info.version) return
        Prefs.setUpdateNotified(this, info.version)
        showSnack("发现新版本 v${info.version}，可在设置中查看")
    }

    override fun showUpdateSheet() {
        val info = (updateStateNow as? UpdateState.Available)?.info ?: return
        if (updateSheet?.isShowing == true) return
        updateSheet = UpdateSheet(this, this, info).also { it.show() }
    }

    override fun openUpdate() {
        val info = (updateStateNow as? UpdateState.Available)?.info
        if (info == null) {
            openUrl(UpdateChecker.RELEASES_URL)
        } else {
            openUrl(info.url.ifEmpty { UpdateChecker.RELEASES_URL })
        }
    }

    // -- misc ----------------------------------------------------------------

    override fun openUrl(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (error: Throwable) {
            showSnack("没有可以打开该链接的应用", error = true)
        }
    }

    override fun copy(text: String, label: String) {
        val manager = getSystemService(ClipboardManager::class.java) ?: return
        manager.setPrimaryClip(ClipData.newPlainText(label, text))
        showSnack("已复制$label")
    }

    override fun showSnack(message: String, error: Boolean) {
        if (isFinishing) return
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                REQUEST_NOTIFICATIONS
            )
        }
    }
}
