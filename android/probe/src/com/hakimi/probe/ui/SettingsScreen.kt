package com.hakimi.probe.ui

import android.content.Context
import android.os.PowerManager
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.hakimi.probe.Bootstrap
import com.hakimi.probe.CaTrust
import com.hakimi.probe.Prefs
import com.hakimi.probe.UpdateState
import org.json.JSONObject

class SettingsScreen(private val context: Context, private val host: Host) {
    val view: ScrollView = ScrollView(context).apply {
        isFillViewport = true
        isVerticalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_NEVER
    }

    private val content = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, context.dp(12f), 0, context.dp(24f))
    }

    private lateinit var envRow: SettingRow
    private lateinit var serviceRow: SettingRow
    private lateinit var modeRow: SettingRow
    private lateinit var scopeRow: SettingRow
    private var scopeCacheKey = ""
    private var scopeCacheValue = ""
    private lateinit var certRow: SettingRow
    private lateinit var certInfo: TextView
    private var certInfoCache = ""

    private lateinit var portRow: SettingRow
    private lateinit var dohPrimaryRow: SettingRow
    private lateinit var dohFallbackRow: SettingRow
    private lateinit var ipCatalogRow: SettingRow
    private lateinit var dohCatalogRow: SettingRow
    private lateinit var prewarmRow: SwitchRow
    private lateinit var userIpRow: SettingRow
    private lateinit var resetCatalogRow: SettingRow
    private lateinit var mirrorRow: SwitchRow
    private lateinit var mirrorSourceRow: SettingRow
    private lateinit var downloadEnabledRow: SwitchRow
    private lateinit var downloadSegmentsRow: SettingRow
    private lateinit var relayEnabledRow: SwitchRow
    private lateinit var relayBaseRow: SettingRow
    private lateinit var relayHostsRow: SettingRow
    private lateinit var relayPathsRow: SettingRow
    private lateinit var relayUaRow: SettingRow
    private lateinit var relayFallbackRow: SwitchRow
    private lateinit var http1HostsRow: SettingRow
    private lateinit var alwaysOnRow: SettingRow
    private lateinit var batteryRow: SettingRow
    private lateinit var refreshCatalogRow: SettingRow
    private lateinit var diagnoseRow: SettingRow
    private lateinit var logRow: SettingRow
    private lateinit var exportConfigRow: SettingRow
    private lateinit var importConfigRow: SettingRow
    private lateinit var exportDiagnosticsRow: SettingRow

    private lateinit var updateRow: SettingRow

    init {
        view.addView(content, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        content.addView(section("连接"))
        modeRow = SettingRow(context, "运行模式", "本地代理 / VPN / TUN")
        modeRow.clickOnce { host.chooseMode() }
        scopeRow = SettingRow(context, "接管范围", "")
        scopeRow.clickOnce { host.chooseAppScope() }
        envRow = SettingRow(context, "环境状态", "证书安装状态")
        envRow.hideChevron()
        serviceRow = SettingRow(context, "核心服务", "本地加速核心的运行状态")
        serviceRow.hideChevron()
        content.addView(rowsCard(modeRow, scopeRow, envRow, serviceRow))
        content.addView(space(10f))

        content.addView(section("证书"))
        certRow = SettingRow(context, "本地 CA", "浏览器信任后才能通过 hakimi 加速")
        certRow.clickOnce { host.openCaSetup() }
        val certCard = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = context.rounded(Palette.SURFACE, 18f, Palette.BORDER, 1f)
            clipToOutline = true
        }
        certCard.addView(certRow)
        certCard.addView(context.divider(0f), LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            context.dp(1f)
        ))
        certInfo = context.monospace("", 10.5f, Palette.TEXT_2).apply {
            setPadding(context.dp(16f), context.dp(10f), context.dp(16f), context.dp(12f))
            setTextIsSelectable(true)
        }
        certCard.addView(certInfo, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        val certActions = context.row()
        certActions.setPadding(context.dp(6f), 0, context.dp(16f), context.dp(8f))
        certActions.addView(textAction("安装证书") { host.openCaSetup() })
        certActions.addView(textAction("导出备份") { host.exportCaBackup() })
        certCard.addView(certActions)
        content.addView(certCard, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            marginStart = context.dp(16f)
            marginEnd = context.dp(16f)
        })
        content.addView(space(10f))

        content.addView(section("网络"))
        portRow = SettingRow(context, "本地端口", "修改前需要先停止加速")
        portRow.clickOnce {
            host.editSetting("proxy.port", "本地端口", "1–65535，修改前需要先停止加速", host.core.port.toString())
        }
        dohPrimaryRow = SettingRow(context, "首选 DoH 端点", "慢时并行补查")
        dohPrimaryRow.clickOnce {
            host.editSetting(
                "doh.primary",
                "首选 DoH 端点",
                "慢时并行补查",
                configString("doh", "primary")
            )
        }
        dohFallbackRow = SettingRow(context, "次选 DoH 端点", "并行补查，答案合并")
        dohFallbackRow.clickOnce {
            host.editSetting(
                "doh.fallback",
                "次选 DoH 端点",
                "并行补查，答案合并",
                configString("doh", "fallback")
            )
        }
        ipCatalogRow = SettingRow(context, "IP 目录", "留空则停用远程 IP 目录")
        ipCatalogRow.clickOnce {
            host.editSetting(
                "catalogs.ip",
                "IP 目录",
                "远端 IP 目录地址，留空停用",
                configString("catalogs", "ip")
            )
        }
        dohCatalogRow = SettingRow(context, "DoH 目录", "留空则停用远程 DoH 列表")
        dohCatalogRow.clickOnce {
            host.editSetting(
                "catalogs.doh",
                "DoH 目录",
                "远端 DoH 目录地址，留空停用",
                configString("catalogs", "doh")
            )
        }
        userIpRow = SettingRow(context, "手动 IP", "本机维护的 IP 表，与目录竞速")
        userIpRow.clickOnce { host.openUserIps() }
        resetCatalogRow = SettingRow(context, "恢复默认目录", "把 IP/DoH 目录恢复为内置地址")
        resetCatalogRow.clickOnce { host.resetCatalogs() }
        prewarmRow = SwitchRow(context, "启动预热")
        prewarmRow.onCheckedChange = { host.setPrewarmEnabled(it) }
        content.addView(rowsCard(
            portRow, dohPrimaryRow, dohFallbackRow, prewarmRow,
            ipCatalogRow, dohCatalogRow, userIpRow, resetCatalogRow
        ))
        content.addView(space(10f))

        content.addView(section("图片中转"))
        relayEnabledRow = SwitchRow(context, "启用中转", "图片改走中转，网页与 API 不受影响")
        relayEnabledRow.onCheckedChange = { host.setImageRelayFlag("enabled", it) }
        relayBaseRow = SettingRow(context, "中转地址", "路径拼在该前缀后")
        relayBaseRow.clickOnce {
            host.editSetting(
                "advanced.imageRelays.pixiv.base",
                "中转地址",
                "必须是 https 地址",
                imageRelayText(imageRelayRule(), "base")
            )
        }
        relayHostsRow = SettingRow(context, "适用域名", "逗号分隔")
        relayHostsRow.clickOnce {
            host.editSetting(
                "advanced.imageRelays.pixiv.hosts",
                "适用域名",
                "多个域名用逗号分隔",
                imageRelayList(imageRelayRule(), "hosts")
            )
        }
        relayPathsRow = SettingRow(context, "只匹配路径", "逗号分隔；留空=整站")
        relayPathsRow.clickOnce {
            host.editSetting(
                "advanced.imageRelays.pixiv.paths",
                "只匹配路径",
                "多个路径前缀用逗号分隔；留空=整站",
                imageRelayList(imageRelayRule(), "paths")
            )
        }
        relayUaRow = SettingRow(context, "请求 UA", "留空则不覆盖")
        relayUaRow.clickOnce {
            host.editSetting(
                "advanced.imageRelays.pixiv.userAgent",
                "请求 UA",
                "留空则透传浏览器的值",
                imageRelayText(imageRelayRule(), "userAgent")
            )
        }
        relayFallbackRow = SwitchRow(context, "失败回落直连", "中转失败时自动改走源站")
        relayFallbackRow.onCheckedChange = { host.setImageRelayFlag("fallbackDirect", it) }
        content.addView(rowsCard(
            relayEnabledRow, relayBaseRow, relayHostsRow,
            relayPathsRow, relayUaRow, relayFallbackRow
        ))
        content.addView(space(10f))

        content.addView(section("下载"))
        mirrorRow = SwitchRow(context, "GitHub 镜像加速")
        mirrorRow.onCheckedChange = { host.setDownloadMirror(it) }
        mirrorSourceRow = SettingRow(context, "镜像列表", "仅公开仓库")
        mirrorSourceRow.clickOnce {
            host.editSetting(
                "advanced.download.mirrorSource",
                "镜像列表",
                "留空停用",
                mirrorSource()
            )
        }
        downloadEnabledRow = SwitchRow(context, "分段下载")
        downloadEnabledRow.onCheckedChange = { host.setDownloadEnabled(it) }
        downloadSegmentsRow = SettingRow(context, "下载线程")
        downloadSegmentsRow.clickOnce { showDownloadThreads() }
        content.addView(rowsCard(
            mirrorRow, mirrorSourceRow,
            downloadEnabledRow, downloadSegmentsRow
        ))
        content.addView(space(10f))

        content.addView(section("并发连接"))
        http1HostsRow = SettingRow(context, "独立连接的站点", "按连接限速的站点，逗号分隔")
        http1HostsRow.clickOnce {
            host.editSetting(
                "advanced.http1Hosts",
                "独立连接的站点",
                "按连接限速的站点，多个用逗号分隔",
                http1Hosts()
            )
        }
        content.addView(rowsCard(http1HostsRow))
        content.addView(space(10f))

        content.addView(section("后台"))
        alwaysOnRow = SettingRow(context, "始终开启", "系统在开机后恢复 VPN")
        alwaysOnRow.clickOnce(1500L) { host.openVpnSettings() }
        batteryRow = SettingRow(context, "后台保活", "关闭电池优化，减少息屏回收")
        batteryRow.clickOnce(1500L) { host.requestBatteryExemption() }
        content.addView(rowsCard(alwaysOnRow, batteryRow))
        content.addView(space(10f))

        content.addView(section("工具"))
        refreshCatalogRow = SettingRow(context, "刷新远程目录", "重新拉取 IP 与 DoH 目录")
        refreshCatalogRow.clickOnce {
            refreshCatalogRow.setBusy(true)
            host.refreshCatalogs()
        }
        diagnoseRow = SettingRow(context, "域名诊断", "查看单域名的完整路由尝试过程")
        diagnoseRow.clickOnce { host.diagnosePrompt() }
        logRow = SettingRow(context, "运行日志", "最近的核心日志，便于定位问题")
        logRow.clickOnce {
            logRow.setBusy(true)
            host.showLog()
        }
        exportConfigRow = SettingRow(context, "导出配置", "自定义站点与网络设置，复制为文本")
        exportConfigRow.clickOnce { host.openExportSites() }
        importConfigRow = SettingRow(context, "导入配置", "粘贴文本导入站点与设置")
        importConfigRow.clickOnce { host.openImportSites() }
        exportDiagnosticsRow = SettingRow(context, "导出诊断包", "包含脱敏配置与运行状态")
        exportDiagnosticsRow.clickOnce {
            exportDiagnosticsRow.setBusy(true)
            host.exportDiagnostics()
        }
        content.addView(
            rowsCard(
                refreshCatalogRow,
                diagnoseRow,
                logRow,
                exportConfigRow,
                importConfigRow,
                exportDiagnosticsRow
            )
        )
        content.addView(space(10f))

        content.addView(section("关于"))
        updateRow = SettingRow(context, "检查更新")
        updateRow.clickOnce(700L) {
            when (host.updateState) {
                UpdateState.Checking -> host.showSnack("正在检查更新，请稍候")
                is UpdateState.Available -> host.showUpdateSheet()
                else -> host.checkUpdate(manual = true)
            }
        }
        val dataRow = SettingRow(context, "数据目录", "点击复制应用私有路径")
        dataRow.setValue(Bootstrap.dataDir(context).absolutePath)
        dataRow.clickOnce(1200L) { host.copy(Bootstrap.dataDir(context).absolutePath, "数据目录") }
        content.addView(rowsCard(updateRow, dataRow))
        content.addView(space(16f))

        content.addView(context.text("本地处理 · 不收集浏览数据", 11f, Palette.MUTED).apply {
            gravity = Gravity.CENTER
            setPadding(0, context.dp(14f), 0, context.dp(14f))
        })
    }

    fun refresh(data: CoreData) {
        val trusted = data.userCaTrusted
        val mode = Prefs.mode(context)
        val vpn = mode == Prefs.MODE_VPN || mode == Prefs.MODE_TUN
        val modeLabel = when (mode) {
            Prefs.MODE_VPN -> "VPN"
            Prefs.MODE_TUN -> "TUN"
            else -> "本地代理"
        }
        val scope = Prefs.scope(context)
        modeRow.setValue(
            modeLabel,
            if (vpn) Palette.ACCENT else Palette.TEXT_2
        )
        scopeRow.setSubtitle(if (vpn) "" else "当前模式不生效")
        scopeRow.setValue(
            scopeSummary(scope),
            when {
                !vpn -> Palette.MUTED
                scope == Prefs.SCOPE_ALL -> Palette.TEXT_2
                else -> Palette.ACCENT
            }
        )
        envRow.setValue(
            when {
                !host.caReady -> "检查中"
                !trusted && !host.caLockReady -> "需设置锁屏"
                !trusted -> "证书未安装"
                data.running -> "运行中"
                else -> "待开启"
            },
            when {
                !host.caReady -> Palette.MUTED
                !trusted -> Palette.AMBER
                data.running -> Palette.GREEN
                else -> Palette.MUTED
            }
        )
        serviceRow.setValue(
            if (data.running) "运行中" else "已停止",
            if (data.running) Palette.GREEN else Palette.MUTED
        )
        certRow.setValue(
            when {
                !host.caReady -> "检查中"
                trusted -> "已信任"
                !host.caLockReady -> "需锁屏"
                else -> "未安装"
            },
            when {
                !host.caReady -> Palette.MUTED
                trusted -> Palette.GREEN
                else -> Palette.AMBER
            }
        )

        val certInfoText = buildString {
            append(data.caSubject.ifEmpty { "—" })
            if (data.caFingerprintSha256.isNotEmpty()) {
                append("\nSHA-256  ").append(CaTrust.displaySha256(data.caFingerprintSha256))
            }
            if (data.caNotAfter.isNotEmpty()) {
                append("\n到期  ").append(data.caNotAfter.take(10))
            }
        }
        // This is the only multi-line view in the page, so a text change
        // moves every row below it. Re-setting identical text would still
        // relayout, and a selectable TextView that churns can drag the
        // ScrollView along; only touch it on a real change.
        if (certInfoCache != certInfoText) {
            certInfoCache = certInfoText
            certInfo.text = certInfoText
        }

        portRow.setValue(data.port.toString())
        dohPrimaryRow.setValue(shorten(configString("doh", "primary")).ifEmpty { "未设置" })
        dohFallbackRow.setValue(shorten(configString("doh", "fallback")).ifEmpty { "未设置" })
        ipCatalogRow.setValue(shorten(configString("catalogs", "ip")).ifEmpty { "未设置" })
        dohCatalogRow.setValue(shorten(configString("catalogs", "doh")).ifEmpty { "未设置" })
        val userIpCount = host.core.configJson.optJSONObject("userIps")?.length() ?: 0
        userIpRow.setValue(
            "$userIpCount 条",
            if (userIpCount > 0) Palette.ACCENT else Palette.MUTED
        )

        val relay = imageRelayRule()
        if (!host.savingConfig) {
            relayEnabledRow.setChecked(relay?.optBoolean("enabled", false) == true)
            relayFallbackRow.setChecked(relay?.optBoolean("fallbackDirect", true) != false)
        }
        val relayBase = imageRelayText(relay, "base")
        relayBaseRow.setValue(
            shorten(relayBase).ifEmpty { "未设置" },
            if (relayBase.isEmpty()) Palette.MUTED else Palette.TEXT_2
        )
        val relayHosts = imageRelayList(relay, "hosts")
        relayHostsRow.setValue(
            shorten(relayHosts).ifEmpty { "未设置" },
            if (relayHosts.isEmpty()) Palette.MUTED else Palette.TEXT_2
        )
        val relayPaths = imageRelayList(relay, "paths")
        relayPathsRow.setValue(
            if (relayPaths.isEmpty()) "全部路径" else shorten(relayPaths),
            if (relayPaths.isEmpty()) Palette.MUTED else Palette.TEXT_2
        )
        val relayUa = imageRelayText(relay, "userAgent")
        relayUaRow.setValue(
            shorten(relayUa).ifEmpty { "跟随浏览器" },
            if (relayUa.isEmpty()) Palette.MUTED else Palette.TEXT_2
        )

        // The source URL doubles as the switch: empty means the mirror is off.
        val mirrorSource = mirrorSource().trim()
        val mirrorEnabled = mirrorSource.isNotEmpty()
        // Keep the tap the user just made visible until the save settles.
        if (!host.savingConfig) mirrorRow.setChecked(mirrorEnabled)
        mirrorSourceRow.setValue(
            if (mirrorEnabled) shorten(mirrorSource) else "未设置",
            if (mirrorEnabled) Palette.TEXT_2 else Palette.MUTED
        )

        if (!host.savingConfig) prewarmRow.setChecked(prewarmEnabled())

        val download = downloadConfig()
        val downloadEnabled = download?.optBoolean("enabled", true) != false
        // Keep the tap the user just made visible until the save settles.
        if (!host.savingConfig) {
            downloadEnabledRow.setChecked(downloadEnabled)
            downloadSegmentsRow.setValue(
                downloadSegments().toString(),
                if (downloadEnabled) Palette.TEXT_2 else Palette.MUTED
            )
        }

        val always = Prefs.systemAlwaysOn(context)
        alwaysOnRow.setValue(
            if (always) "已开启" else "未开启",
            if (always) Palette.GREEN else Palette.MUTED
        )
        val power = context.getSystemService(PowerManager::class.java)
        val exempt = power?.isIgnoringBatteryOptimizations(context.packageName) == true
        batteryRow.setValue(
            if (exempt) "已允许" else "受限制",
            if (exempt) Palette.GREEN else Palette.AMBER
        )

        portRow.setBusy(host.savingConfig)
        dohPrimaryRow.setBusy(host.savingConfig)
        dohFallbackRow.setBusy(host.savingConfig)
        ipCatalogRow.setBusy(host.savingConfig)
        dohCatalogRow.setBusy(host.savingConfig)
        userIpRow.setBusy(host.savingConfig)
        resetCatalogRow.setBusy(host.savingConfig)
        mirrorRow.setBusy(host.savingConfig)
        mirrorSourceRow.setBusy(host.savingConfig)
        downloadEnabledRow.setBusy(host.savingConfig)
        prewarmRow.setBusy(host.savingConfig)
        // The thread count has no effect while segmentation is off; a row that
        // still opens a picker would imply otherwise.
        downloadSegmentsRow.setBusy(host.savingConfig || !downloadEnabled)
        relayEnabledRow.setBusy(host.savingConfig)
        relayBaseRow.setBusy(host.savingConfig)
        relayHostsRow.setBusy(host.savingConfig)
        relayPathsRow.setBusy(host.savingConfig)
        relayUaRow.setBusy(host.savingConfig)
        relayFallbackRow.setBusy(host.savingConfig)
        refreshCatalogRow.setBusy(host.refreshingCatalogs)
        diagnoseRow.setBusy(host.diagnosing)
        logRow.setBusy(host.loadingLog)
        exportConfigRow.setBusy(host.exportingSites)
        importConfigRow.setBusy(host.importingSites)
        exportDiagnosticsRow.setBusy(host.exportingDiagnostics)
        refreshCatalogRow.setValue(if (host.refreshingCatalogs) "刷新中…" else "", Palette.MUTED)
        diagnoseRow.setValue(if (host.diagnosing) "诊断中…" else "", Palette.MUTED)
        logRow.setValue(if (host.loadingLog) "读取中…" else "", Palette.MUTED)
        exportDiagnosticsRow.setValue(
            if (host.exportingDiagnostics) "导出中…" else "",
            Palette.MUTED
        )
        val coreVersion = host.coreVersion.ifEmpty { data.version }.ifEmpty { "—" }
        updateRow.setSubtitle("客户端版本 ${host.appVersion} · Rust Core $coreVersion")
        when (val update = host.updateState) {
            UpdateState.Idle -> {
                updateRow.setValue("尚未检查", Palette.MUTED)
                updateRow.setBusy(false)
            }
            UpdateState.Checking -> {
                updateRow.setValue("检查中…", Palette.MUTED)
                updateRow.setBusy(true)
            }
            UpdateState.UpToDate -> {
                updateRow.setValue("已是最新", Palette.GREEN)
                updateRow.setBusy(false)
            }
            is UpdateState.Available -> {
                updateRow.setValue("v${update.info.version}", Palette.ACCENT)
                updateRow.setBusy(false)
            }
            UpdateState.Failed -> {
                updateRow.setValue("暂时无法检查", Palette.AMBER)
                updateRow.setBusy(false)
            }
        }
    }

    private fun scopeSummary(scope: String): String {
        if (scope != Prefs.SCOPE_ONLY) return "全部应用"
        val packages = Prefs.allowedApps(context)
        val key = "${packages.size}|${packages.hashCode()}"
        if (key == scopeCacheKey) return scopeCacheValue
        scopeCacheKey = key
        scopeCacheValue = if (packages.isEmpty()) {
            "未选择应用"
        } else {
            "${packages.size} 个 · ${labelOf(packages)}"
        }
        return scopeCacheValue
    }

    private fun labelOf(packages: Set<String>): String = packages
        .map { packageName ->
            runCatching {
                context.packageManager.getApplicationLabel(
                    context.packageManager.getApplicationInfo(packageName, 0)
                ).toString()
            }.getOrDefault(packageName)
        }
        .minOrNull()
        .orEmpty()

    private fun rowsCard(vararg rows: View): LinearLayout {
        val card = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = context.rounded(Palette.SURFACE, 18f, Palette.BORDER, 1f)
            clipToOutline = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                marginStart = context.dp(16f)
                marginEnd = context.dp(16f)
            }
        }
        rows.forEachIndexed { index, row ->
            if (index > 0) {
                card.addView(context.divider(0f), LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    context.dp(1f)
                ))
            }
            card.addView(row)
        }
        return card
    }

    private fun section(title: String): TextView =
        context.text(title, 12f, Palette.MUTED, medium = true).apply {
            setPadding(context.dp(16f), context.dp(20f), context.dp(16f), context.dp(8f))
        }

    private fun textAction(label: String, action: () -> Unit): TextView =
        context.text(label, 13.5f, Palette.ACCENT, medium = true).apply {
            setPadding(context.dp(10f), context.dp(10f), context.dp(10f), context.dp(10f))
            background = context.selectableBorderless()
            clickOnce { action() }
        }

    private fun configString(group: String, key: String): String {
        val core = host.core
        return core.configJson.optJSONObject(group)?.optString(key).orEmpty()
    }

    private fun imageRelayRule(): JSONObject? {
        val rules = host.core.configJson
            .optJSONObject("advanced")
            ?.optJSONArray("imageRelays")
            ?: return null
        return (0 until rules.length())
            .mapNotNull { rules.optJSONObject(it) }
            .firstOrNull { it.optString("id") == "pixiv" }
    }

    private fun imageRelayText(rule: JSONObject?, key: String): String {
        val value = rule?.opt(key) ?: return ""
        return if (value == JSONObject.NULL) "" else value.toString()
    }

    private fun imageRelayList(rule: JSONObject?, key: String): String {
        val values = rule?.optJSONArray(key) ?: return ""
        return (0 until values.length())
            .mapNotNull { values.optString(it).takeIf { entry -> entry.isNotEmpty() } }
            .joinToString(", ")
    }

    private fun mirrorSource(): String = host.core.configJson
        .optJSONObject("advanced")
        ?.optJSONObject("download")
        ?.optString("mirrorSource")
        .orEmpty()

    private fun downloadConfig(): JSONObject? = host.core.configJson
        .optJSONObject("advanced")
        ?.optJSONObject("download")

    private fun prewarmEnabled(): Boolean = host.core.configJson
        .optJSONObject("advanced")
        ?.optBoolean("prewarmEnabled", false)
        ?: false

    /// A config written while every download field still matched the defaults
    /// has no `download` object at all, so the shipped value is the fallback.
    /// The runtime clamps to 2..8; a hand-edited value outside that range must
    /// not leave the row showing something else.
    private fun downloadSegments(): Int =
        (downloadConfig()?.optInt("segments", 6) ?: 6).coerceIn(2, 8)

    /// The same sheet / selected-row language as the 运行模式 chooser, with the
    /// options laid out as a compact grid so seven values do not become a long
    /// full-height list.
    private fun showDownloadThreads() {
        val current = downloadSegments()
        val sheet = Sheet(context, "下载线程", "同时下载的分段数")
        val grid = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }

        (2..8).chunked(4).forEachIndexed { rowIndex, values ->
            val row = context.row()
            values.forEachIndexed { index, value ->
                val active = value == current
                val cell = context.text(
                    value.toString(),
                    15f,
                    if (active) Palette.ACCENT_DIM else Palette.TEXT,
                    medium = true
                ).apply {
                    gravity = Gravity.CENTER
                    background = if (active) {
                        context.rounded(Palette.ACCENT_SOFT, 10f, Palette.ACCENT, 1f)
                    } else {
                        context.rounded(Palette.SURFACE_2, 10f, Palette.BORDER, 1f)
                    }
                    clickOnce(300L) {
                        sheet.dismiss()
                        downloadSegmentsRow.setValue(value.toString(), Palette.TEXT_2)
                        host.setDownloadSegments(value)
                    }
                }
                row.addView(cell, LinearLayout.LayoutParams(0, context.dp(46f), 1f).apply {
                    marginEnd = if (index == values.lastIndex) 0 else context.dp(8f)
                })
            }
            // Keep the last row's cells on the same four-column grid.
            repeat(4 - values.size) {
                row.addView(View(context), LinearLayout.LayoutParams(0, 1, 1f))
            }
            grid.addView(row, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { if (rowIndex > 0) topMargin = context.dp(8f) })
        }

        sheet.add(grid)
        sheet.show()
    }

    /// Joined for the edit dialog; the same comma-separated shape the desktop
    /// settings field uses.
    private fun http1Hosts(): String {
        val hosts = host.core.configJson
            .optJSONObject("advanced")
            ?.optJSONArray("http1Hosts")
            ?: return ""
        return (0 until hosts.length())
            .mapNotNull { hosts.optString(it).takeIf { value -> value.isNotEmpty() } }
            .joinToString(", ")
    }

    private fun shorten(value: String): String = when {
        value.isEmpty() -> ""
        value.length <= 34 -> value
        else -> value.take(31) + "…"
    }

    private fun space(height: Float): View = View(context).apply {
        layoutParams = LinearLayout.LayoutParams(1, context.dp(height))
    }
}
