package com.hakimi.probe.ui

import android.content.Context
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.hakimi.probe.HakimiVpnService
import com.hakimi.probe.Prefs
import com.hakimi.probe.R
import com.hakimi.probe.TunService

class HomeScreen(private val context: Context, private val host: Host) {
    val view: ScrollView = ScrollView(context).apply {
        isFillViewport = true
        isVerticalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_NEVER
    }

    private val content = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, context.dp(12f), 0, context.dp(24f))
    }

    private val hero = context.card(
        radius = 18f,
        fill = Palette.SURFACE,
        padding = 14f,
        stroke = Palette.BORDER
    )
    private val ring = StatusRingView(context)
    private lateinit var heroTitle: TextView
    private lateinit var heroSubtitle: TextView
    private lateinit var heroAction: TextView
    private lateinit var tunModePanel: LinearLayout
    private lateinit var tunFragmentOption: TextView
    private lateinit var tunSpoofOption: TextView

    private lateinit var warning: LinearLayout
    private lateinit var warningTitle: TextView
    private lateinit var warningSubtitle: TextView

    private lateinit var previewRows: LinearLayout
    private var previewSignature = ""
    private lateinit var overviewSub: TextView

    init {
        view.addView(content, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))

        buildHero()
        content.addView(hero, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            marginStart = context.dp(16f)
            marginEnd = context.dp(16f)
        })

        warning = buildWarning()
        content.addView(warning, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = context.dp(10f)
            marginStart = context.dp(16f)
            marginEnd = context.dp(16f)
        })

        content.addView(buildSectionHeader())
        content.addView(buildListPanel(), LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            marginStart = context.dp(16f)
            marginEnd = context.dp(16f)
        })

        content.addView(space(16f))
        content.addView(buildFooter())
    }

    fun refresh(data: CoreData) {
        val mode = Prefs.mode(context)
        val vpnMode = mode == Prefs.MODE_VPN || mode == Prefs.MODE_TUN
        val needsCa = mode != Prefs.MODE_TUN
        val vpnActive = vpnMode && (mode == Prefs.MODE_TUN && TunService.active ||
            mode == Prefs.MODE_VPN && HakimiVpnService.active)
        ring.setActive(data.running || vpnActive)
        heroAction.visibility = if (!host.caReady && needsCa) View.GONE else View.VISIBLE

        when {
            needsCa && !host.caReady -> {
                heroTitle.text = "正在检查环境"
                heroSubtitle.text = "读取证书与核心状态"
                heroAction.text = ""
                heroAction.isEnabled = false
            }
            needsCa && !data.userCaTrusted -> {
                if (!host.caLockReady) {
                    heroTitle.text = "需要设置锁屏"
                    heroSubtitle.text = "安装 CA 需要先设置锁屏"
                    bindAction("设置") { host.openCaSetup() }
                } else {
                    heroTitle.text = "需要安装证书"
                    heroSubtitle.text = "安装本地 CA 后才能加速"
                    bindAction("安装") { host.openCaSetup() }
                }
            }
            vpnMode && vpnActive -> {
                val tun = mode == Prefs.MODE_TUN
                heroTitle.text = if (tun) "TUN 已开启" else "VPN 已开启"
                heroSubtitle.text = when {
                    tun -> {
                        val label = if (tunDecoyEnabled(data)) "SNI 伪装" else "SNI 分片"
                        "$label · 无需证书"
                    }
                    data.running -> captureSummary()
                    else -> "核心重连中"
                }
                bindAction("暂停") { host.toggleAcceleration() }
            }
            vpnMode && (host.startingAcceleration || data.running) -> {
                heroTitle.text = if (mode == Prefs.MODE_TUN) "正在建立 TUN" else "正在建立 VPN"
                if (host.startingAcceleration) {
                    heroSubtitle.text = "正在启动本地核心"
                    busyAction()
                } else {
                    // The core is up but the tunnel is not: keep 暂停 reachable so a
                    // failed establish can still be cancelled from here.
                    heroSubtitle.text = "核心已就绪，正在接管网络"
                    bindAction("暂停") { host.toggleAcceleration() }
                }
            }
            vpnMode -> {
                val tun = mode == Prefs.MODE_TUN
                heroTitle.text = if (tun) "TUN 已暂停" else "VPN 已暂停"
                heroSubtitle.text = if (tun) {
                    val label = if (tunDecoyEnabled(data)) "SNI 伪装" else "SNI 分片"
                    "$label · 无需证书"
                } else {
                    "开启后走加速"
                }
                bindAction("开启") { host.toggleAcceleration() }
            }
            host.startingAcceleration -> {
                heroTitle.text = "正在启动"
                heroSubtitle.text = "本地核心启动中"
                busyAction()
            }
            data.running -> {
                heroTitle.text = "加速已开启"
                heroSubtitle.text = data.endpoint
                bindAction("暂停") { host.toggleAcceleration() }
            }
            else -> {
                heroTitle.text = "加速已暂停"
                heroSubtitle.text = data.endpoint
                bindAction("开启") { host.toggleAcceleration() }
            }
        }

        val tun = mode == Prefs.MODE_TUN
        tunModePanel.visibility = if (tun) View.VISIBLE else View.GONE
        if (tun) {
            val spoof = tunDecoyEnabled(data)
            styleTunOption(tunFragmentOption, selected = !spoof)
            styleTunOption(tunSpoofOption, selected = spoof)
            tunFragmentOption.isEnabled = !host.savingConfig
            tunSpoofOption.isEnabled = !host.savingConfig
            tunFragmentOption.alpha = if (host.savingConfig) 0.55f else 1f
            tunSpoofOption.alpha = if (host.savingConfig) 0.55f else 1f
        }

        updateWarning(data)
        updatePreview(data)
        overviewSub.text = buildString {
            append(data.siteCount).append(" 个站点")
            if (data.failedDomains > 0) {
                append(" · ").append(data.failedDomains).append(" 个超时")
            } else if (data.normalDomains > 0) {
                append(" · ").append(data.normalDomains).append(" 个正常")
            }
        }
    }

    /** Action is inert until the core reports a running listener. */
    private fun busyAction() {
        heroAction.text = "启动中"
        heroAction.isEnabled = false
        heroAction.setTextColor(Palette.MUTED)
    }

    /** Restores the accent styling a former [busyAction] removed. */
    private fun bindAction(label: String, action: () -> Unit) {
        heroAction.text = label
        heroAction.isEnabled = true
        heroAction.setTextColor(Palette.ACCENT)
        heroAction.clickOnce { action() }
    }

    /** Mirrors what the VPN actually captured, not what the mode is called. */
    private fun captureSummary(): String {
        val count = Prefs.allowedApps(context).size
        return if (Prefs.scope(context) == Prefs.SCOPE_ONLY && count > 0) {
            "仅 $count 个应用"
        } else {
            "全部应用走加速"
        }
    }

    private fun buildHero() {
        val inner = context.row()
        hero.addView(inner, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))

        ring.onToggle = { host.toggleAcceleration() }
        inner.addView(ring, LinearLayout.LayoutParams(context.dp(84f), context.dp(84f)))

        val body = context.column()
        body.setPadding(context.dp(12f), 0, context.dp(6f), 0)
        heroTitle = context.text("加速已开启", 19f, Palette.TEXT, medium = true)
        body.addView(heroTitle)
        heroSubtitle = context.monospace("127.0.0.1:8443", 11f, Palette.MUTED)
        heroSubtitle.setPadding(0, context.dp(4f), 0, 0)
        body.addView(heroSubtitle)
        inner.addView(body, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

        heroAction = context.text("暂停", 13.5f, Palette.ACCENT, medium = true).apply {
            gravity = Gravity.CENTER
            setPadding(context.dp(12f), context.dp(8f), context.dp(12f), context.dp(8f))
            isClickable = true
            isFocusable = true
            background = context.ripple(Palette.ACCENT_SOFT, 12f, 0x1A0EA5E9)
        }
        inner.addView(heroAction)

        tunModePanel = context.column().apply {
            visibility = View.GONE
        }
        tunModePanel.addView(
            context.divider(0f),
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                context.dp(1f)
            ).apply { topMargin = context.dp(12f) }
        )
        val tunRow = context.row()
        tunRow.setPadding(0, context.dp(10f), 0, 0)
        tunRow.addView(context.text("TUN SNI", 10.5f, Palette.MUTED, medium = true, letterSpacing = 0.04f))
        tunRow.addView(View(context), LinearLayout.LayoutParams(0, 1, 1f))
        val chips = context.row()
        tunFragmentOption = tunOption("分片", "TUN SNI 分片") { host.setTunDecoySni(false) }
        tunSpoofOption = tunOption("伪装", "TUN SNI 伪装") { host.setTunDecoySni(true) }
        chips.addView(tunFragmentOption)
        chips.addView(tunSpoofOption, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { marginStart = context.dp(4f) })
        tunRow.addView(chips)
        tunModePanel.addView(tunRow, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        hero.addView(tunModePanel, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
    }

    private fun tunOption(label: String, description: String, action: () -> Unit): TextView =
        context.text(label, 11.5f, Palette.TEXT_2, medium = true).apply {
            gravity = Gravity.CENTER
            setPadding(context.dp(14f), context.dp(8f), context.dp(14f), context.dp(8f))
            isClickable = true
            isFocusable = true
            contentDescription = description
            clickOnce { if (isEnabled) action() }
        }

    private fun styleTunOption(option: TextView, selected: Boolean) {
        if (option.isSelected == selected) return
        option.isSelected = selected
        if (selected) {
            option.setTextColor(Palette.ACCENT_DIM)
            option.background = context.ripple(Palette.ACCENT_SOFT, 14f, 0x1A0EA5E9)
        } else {
            option.setTextColor(Palette.MUTED)
            option.background = context.ripple(0, 14f, 0x1A0EA5E9)
        }
    }

    private fun tunDecoyEnabled(data: CoreData): Boolean =
        data.configJson.optJSONObject("advanced")
            ?.optBoolean("tunDecoySni", false)
            ?: false

    private fun buildWarning(): LinearLayout {
        val card = context.card(
            radius = 16f,
            fill = 0xFFFFF8EC.toInt(),
            padding = 12f,
            stroke = 0x33B07A1E
        )
        card.visibility = View.GONE
        val texts = context.column()
        warningTitle = context.text("", 12f, Palette.TEXT, medium = true)
        warningSubtitle = context.text("", 10f, 0xFF8A651D.toInt())
        warningSubtitle.setPadding(0, context.dp(3f), 0, 0)
        texts.addView(warningTitle)
        texts.addView(warningSubtitle)
        card.addView(texts)
        card.clickOnce { host.showLog() }
        return card
    }

    private fun updateWarning(data: CoreData) {
        if (data.proxyError.isNotEmpty()) {
            warningTitle.text = "核心服务异常"
            warningSubtitle.text = data.proxyError
            warning.visibility = View.VISIBLE
        } else {
            warning.visibility = View.GONE
        }
    }

    private fun buildSectionHeader(): View {
        val row = context.row()
        row.setPadding(context.dp(16f), context.dp(20f), context.dp(16f), context.dp(8f))
        row.addView(context.text("站点", 12f, Palette.MUTED, medium = true))
        row.addView(View(context), LinearLayout.LayoutParams(0, 1, 1f))
        val more = context.text("全部", 13f, Palette.ACCENT, medium = true).apply {
            setPadding(context.dp(8f), context.dp(4f), 0, context.dp(4f))
            clickOnce { host.setTab(1) }
        }
        row.addView(more)
        return row
    }

    private fun buildListPanel(): View {
        val panel = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = context.rounded(Palette.SURFACE, 18f, Palette.BORDER, 1f)
            clipToOutline = true
        }
        previewRows = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
        panel.addView(previewRows, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        panel.addView(context.divider(0f), LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            context.dp(1f)
        ))

        val overview = context.row()
        overview.setPadding(
            context.dp(14f), context.dp(12f),
            context.dp(14f), context.dp(12f)
        )
        overview.addView(context.text("运行概览", 14f, Palette.TEXT, medium = true))
        overviewSub = context.text("", 12f, Palette.MUTED).apply {
            gravity = Gravity.END
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        overview.addView(overviewSub, LinearLayout.LayoutParams(
            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
        ))
        overview.addView(context.text("›", 20f, Palette.MUTED).apply {
            setPadding(context.dp(7f), 0, 0, 0)
        })
        overview.isClickable = true
        overview.isFocusable = true
        overview.background = context.selectableBackground()
        overview.clickOnce { OverviewSheet(context, host).show() }
        panel.addView(overview, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        return panel
    }

    private fun updatePreview(data: CoreData) {
        val preview = (data.sites.filter { it.enabled }.ifEmpty { data.sites }).take(6)
        val signature = preview.joinToString("|") {
            "${it.id}:${it.enabled}:${it.summary}:${it.state}"
        }
        if (signature == previewSignature) return
        previewSignature = signature
        previewRows.removeAllViews()
        if (preview.isEmpty()) {
            val empty = context.text("还没有站点，前往站点页添加", 11.5f, Palette.MUTED).apply {
                gravity = Gravity.CENTER
                setPadding(0, context.dp(22f), 0, context.dp(22f))
            }
            previewRows.addView(empty, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ))
            return
        }
        preview.forEachIndexed { index, site ->
            if (index > 0) {
                previewRows.addView(context.divider(58f), LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    context.dp(1f)
                ))
            }
            val rowView = SiteRowView(context, compact = true)
            rowView.bind(site)
            rowView.onOpen = { host.openSite(site.id) }
            rowView.onToggle = { host.setGroupEnabled(site.id, it) }
            previewRows.addView(rowView, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ))
        }
    }

    private fun buildFooter(): View =
        context.text("本地处理 · 不收集浏览数据", 11f, Palette.MUTED).apply {
            gravity = Gravity.CENTER
            setPadding(0, context.dp(14f), 0, context.dp(14f))
        }

    private fun space(height: Float): View = View(context).apply {
        layoutParams = LinearLayout.LayoutParams(1, context.dp(height))
    }
}
