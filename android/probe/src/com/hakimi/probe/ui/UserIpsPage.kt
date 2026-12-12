package com.hakimi.probe.ui

import android.app.Dialog
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.Window
import android.view.WindowInsets
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.widget.ArrayAdapter
import android.widget.AutoCompleteTextView
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.hakimi.probe.Native
import com.hakimi.probe.R
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

private fun applySystemBarInsets(view: View) {
    if (android.os.Build.VERSION.SDK_INT < 23) return
    view.setOnApplyWindowInsetsListener { v, insets ->
        val top: Int
        val bottom: Int
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            top = insets.getInsets(WindowInsets.Type.statusBars()).top
            bottom = insets.getInsets(WindowInsets.Type.navigationBars()).bottom
        } else {
            @Suppress("DEPRECATION")
            top = insets.systemWindowInsetTop
            @Suppress("DEPRECATION")
            bottom = insets.systemWindowInsetBottom
        }
        v.setPadding(0, top, 0, bottom)
        insets
    }
}

private data class IpEntry(
    val host: String,
    val ips: List<String>,
    val site: String?,
    val routed: Boolean,
    val warn: String?,
)

private data class Verdict(
    val label: String,
    val ok: Boolean = false,
    val pending: Boolean = false,
)

private fun JSONObject.optNullableString(key: String): String? =
    if (isNull(key)) null else optString(key).takeIf { it.isNotEmpty() }

/**
 * Manually maintained addresses, as a full screen rather than a sheet: the
 * cards plus an editor do not fit in a 64% sheet on a phone.
 */
class UserIpsPage(
    context: Context,
    private val host: Host,
    private val initialDomain: String? = null,
) : Dialog(context, R.style.SheetDialog) {
    companion object {
        // Dismissing the page must not drop verdicts the user waited for.
        private val sharedVerdicts = mutableMapOf<String, Verdict>()
    }

    private val executor = Executors.newSingleThreadExecutor()
    private val handler = android.os.Handler(android.os.Looper.getMainLooper())
    @Volatile private var closed = false
    private var entries: List<IpEntry> = emptyList()
    private var search = ""
    private lateinit var listHost: LinearLayout
    private lateinit var searchField: EditText
    private lateinit var summaryView: TextView
    private lateinit var summaryToggle: TextView
    private val expandedHosts = mutableSetOf<String>()
    private var expandInitialized = false
    private var inlineHost: String? = null
    private var inlineField: EditText? = null
    private var inlineDraft = ""
    private var probeAfterReload: String? = null
    private var armedHost: String? = null
    private var armedIp: String? = null

    private val verdicts: MutableMap<String, Verdict> get() = sharedVerdicts

    init {
        requestWindowFeature(Window.FEATURE_NO_TITLE)
        window?.let {
            it.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            it.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT)
            it.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
            it.setDimAmount(0f)
            it.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        }
        setContentView(buildRoot())
        initialDomain?.let {
            search = it
            searchField.setText(it)
        }
        reload()
    }

    override fun dismiss() {
        closed = true
        super.dismiss()
        executor.shutdownNow()
    }

    private fun buildRoot(): View {
        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Palette.BG)
        }
        applySystemBarInsets(root)
        root.addView(appBar())
        root.addView(searchRow())
        root.addView(summaryRow())
        root.addView(listScroll(), LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
        ))
        root.addView(addButton())
        return root
    }

    private fun appBar(): View {
        val bar = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Palette.SURFACE)
            setPadding(context.dp(6f), context.dp(6f), context.dp(12f), context.dp(6f))
        }
        val back = context.text("‹", 26f, Palette.TEXT).apply {
            gravity = Gravity.CENTER
            background = context.selectableBorderless()
        }
        back.clickOnce { dismiss() }
        bar.addView(back, LinearLayout.LayoutParams(context.dp(40f), context.dp(40f)))
        bar.addView(
            context.text("手动 IP", 17f, Palette.TEXT, medium = true),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = context.dp(4f)
            }
        )
        val copy = context.text("复制", 13f, Palette.ACCENT, medium = true).apply {
            setPadding(context.dp(10f), context.dp(8f), context.dp(10f), context.dp(8f))
            background = context.selectableBorderless()
        }
        copy.clickOnce {
            val text = entries.joinToString("\n") { entry ->
                "${entry.host} ${entry.ips.joinToString(", ")}"
            }
            host.copy(text, "手动 IP")
        }
        bar.addView(copy)
        val import = context.text("导入", 13f, Palette.ACCENT, medium = true).apply {
            setPadding(context.dp(10f), context.dp(8f), context.dp(10f), context.dp(8f))
            background = context.selectableBorderless()
        }
        import.clickOnce { openImportDialog() }
        bar.addView(import)
        return bar
    }

    private fun searchRow(): View {
        val field = EditText(context).apply {
            hint = "搜索域名"
            textSize = 13f
            setSingleLine(true)
            setTextColor(Palette.TEXT)
            setHintTextColor(Palette.MUTED)
            background = context.rounded(Palette.SURFACE_HI, 10f, Palette.BORDER, 1f)
            setPadding(context.dp(12f), context.dp(8f), context.dp(12f), context.dp(8f))
            includeFontPadding = false
        }
        searchField = field
        field.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(value: Editable?) {
                search = value?.toString()?.trim() ?: ""
                render()
            }
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
        val clear = context.text("×", 18f, Palette.MUTED).apply {
            gravity = Gravity.CENTER
            background = context.selectableBorderless()
            visibility = View.GONE
            contentDescription = "清除搜索"
        }
        clear.clickOnce {
            field.setText("")
            field.requestFocus()
        }
        field.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(value: Editable?) {
                clear.visibility = if (value.isNullOrEmpty()) View.GONE else View.VISIBLE
            }
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(field, LinearLayout.LayoutParams(
            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
        ))
        row.addView(clear, LinearLayout.LayoutParams(context.dp(36f), context.dp(36f)).apply {
            marginStart = context.dp(6f)
        })
        val wrap = LinearLayout(context).apply {
            setPadding(context.dp(16f), context.dp(10f), context.dp(16f), context.dp(4f))
        }
        wrap.addView(row, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        return wrap
    }

    private fun summaryRow(): View {
        summaryView = context.text("", 11.5f, Palette.MUTED).apply {
            setPadding(0, 0, context.dp(8f), 0)
            visibility = View.GONE
        }
        summaryToggle = context.text("全部收起", 11.5f, Palette.ACCENT, medium = true).apply {
            setPadding(context.dp(8f), context.dp(4f), 0, context.dp(4f))
            background = context.selectableBorderless()
            visibility = View.GONE
            clickOnce { toggleAll() }
        }
        return context.row().apply {
            setPadding(context.dp(16f), 0, context.dp(16f), context.dp(4f))
            addView(summaryView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(summaryToggle)
        }
    }

    private fun updateSummary() {
        if (entries.isEmpty()) {
            summaryView.visibility = View.GONE
            summaryToggle.visibility = View.GONE
            return
        }
        var ok = 0
        var failed = 0
        var pending = 0
        for (entry in entries) {
            for (ip in entry.ips) {
                val verdict = verdicts["${entry.host}|$ip"] ?: continue
                when {
                    verdict.pending -> pending++
                    verdict.ok -> ok++
                    else -> failed++
                }
            }
        }
        val ips = entries.sumOf { it.ips.size }
        val state = when {
            pending > 0 -> "$pending 测试中"
            failed > 0 && ok > 0 -> "$ok 可用 · $failed 失败"
            failed > 0 -> "$failed 失败"
            ok > 0 -> "$ok 可用"
            else -> "未测试"
        }
        summaryView.text = "${entries.size} 个域名 · $ips 个 IP · $state"
        summaryView.visibility = View.VISIBLE
        summaryToggle.visibility = View.VISIBLE
        summaryToggle.text = if (entries.all { expandedHosts.contains(it.host) }) {
            "全部收起"
        } else {
            "全部展开"
        }
    }

    private fun toggleAll() {
        if (entries.all { expandedHosts.contains(it.host) }) {
            expandedHosts.clear()
        } else {
            entries.forEach { expandedHosts.add(it.host) }
        }
        render()
    }

    private fun toggleHost(host: String) {
        if (!expandedHosts.remove(host)) expandedHosts.add(host)
        render()
    }

    private fun ensureExpanded(parsed: List<IpEntry>) {
        if (expandInitialized) return
        expandInitialized = true
        // Keep the old, simple first impression for a short table; a long
        // table opens collapsed so the page stays scannable.
        if (parsed.size <= 3) parsed.forEach { expandedHosts.add(it.host) }
    }

    private fun listScroll(): View {
        listHost = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(context.dp(12f), context.dp(4f), context.dp(12f), context.dp(12f))
        }
        return ScrollView(context).apply {
            isFillViewport = false
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(listHost)
        }
    }

    private fun addButton(): View {
        val wrap = LinearLayout(context).apply {
            setPadding(context.dp(16f), context.dp(4f), context.dp(16f), context.dp(12f))
        }
        val button = context.primaryButton("＋ 添加域名") { openEditor(null) }
        wrap.addView(button, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        return wrap
    }

    private fun <T> native(block: () -> T, done: (T?) -> Unit) {
        if (closed) return
        executor.execute {
            val value = runCatching { block() }.getOrNull()
            handler.post { if (!closed) done(value) }
        }
    }

    private fun reload() {
        native({ Native.userIps() }, { payload ->
            val root = payload?.let { runCatching { JSONObject(it) }.getOrNull() }
            val parsed = root
                ?.takeUnless { it.has("error") }
                ?.let { runCatching { parseHosts(it) }.getOrNull() }
            if (parsed == null) {
                host.showSnack("读取手动 IP 失败", error = true)
            } else {
                ensureExpanded(parsed)
                entries = parsed
                render()
                val pending = probeAfterReload
                probeAfterReload = null
                pending?.let { name ->
                    entries.firstOrNull { it.host.equals(name, ignoreCase = true) }
                        ?.let { probeHost(it) }
                }
            }
        })
    }

    private fun parseHosts(root: JSONObject): List<IpEntry> {
        val hosts = root.optJSONArray("hosts") ?: return emptyList()
        val list = ArrayList<IpEntry>(hosts.length())
        for (index in 0 until hosts.length()) {
            val item = hosts.getJSONObject(index)
            val ips = item.optJSONArray("ips") ?: JSONArray()
            list.add(
                IpEntry(
                    host = item.optString("host"),
                    ips = (0 until ips.length()).map { ips.optString(it) },
                    site = item.optNullableString("site"),
                    routed = item.optBoolean("routed"),
                    warn = item.optNullableString("warn"),
                )
            )
        }
        return list
    }

    private fun render() {
        updateSummary()
        listHost.removeAllViews()
        val query = search.lowercase()
        val shown = entries.filter { query.isEmpty() || it.host.lowercase().contains(query) }
        if (entries.isEmpty()) {
            listHost.addView(emptyState())
            return
        }
        if (shown.isEmpty()) {
            listHost.addView(emptyText("没有匹配「$search」的域名"))
            return
        }
        for (entry in shown) {
            listHost.addView(cardFor(entry))
        }
    }

    private fun emptyText(value: String): View =
        context.text(value, 12f, Palette.MUTED).apply {
            gravity = Gravity.CENTER
            setPadding(context.dp(20f), context.dp(40f), context.dp(20f), context.dp(40f))
        }

    private fun emptyState(): View {
        val badge = context.text("＋", 26f, Palette.ACCENT, medium = true).apply {
            gravity = Gravity.CENTER
            background = context.rounded(Palette.ACCENT_SOFT, 28f)
        }
        val title = context.text("还没有手动 IP", 14f, Palette.TEXT, medium = true).apply {
            gravity = Gravity.CENTER
            setPadding(0, context.dp(14f), 0, 0)
        }
        return context.column().apply {
            gravity = Gravity.CENTER
            setPadding(context.dp(24f), context.dp(30f), context.dp(24f), context.dp(30f))
            background = context.rounded(Palette.SURFACE, 18f, Palette.BORDER, 1f)
            elevation = context.dp(1f).toFloat()
            addView(badge, LinearLayout.LayoutParams(context.dp(56f), context.dp(56f)))
            addView(title)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = context.dp(18f) }
        }
    }

    private fun cardFor(entry: IpEntry): View {
        val expanded = expandedHosts.contains(entry.host)
        val card = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = context.rounded(Palette.SURFACE, 16f, Palette.BORDER)
            setPadding(0, context.dp(4f), 0, context.dp(6f))
            elevation = context.dp(1f).toFloat()
        }
        card.addView(headRow(entry, expanded))
        if (expanded) {
            card.addView(context.divider(12f))
            for (ip in entry.ips) {
                card.addView(ipRow(entry, ip))
            }
            card.addView(inlineRow(entry))
        }
        return card.apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = context.dp(10f) }
        }
    }

    private fun headRow(entry: IpEntry, expanded: Boolean): View {
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(context.dp(14f), context.dp(10f), context.dp(12f), 0)
        }
        val top = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val chevron = context.text(if (expanded) "▾" else "▸", 14f, Palette.MUTED).apply {
            gravity = Gravity.CENTER
            background = context.selectableBorderless()
            contentDescription = if (expanded) "收起" else "展开"
        }
        chevron.clickOnce { toggleHost(entry.host) }
        top.addView(chevron, LinearLayout.LayoutParams(context.dp(24f), context.dp(36f)))
        val name = context.monospace(entry.host, 13.5f, Palette.TEXT).apply {
            includeFontPadding = true
            background = context.selectableBorderless()
        }
        name.clickOnce { toggleHost(entry.host) }
        top.addView(name, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

        val actions = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        actions.addView(action("测试") { probeHost(entry) })
        actions.addView(action("编辑") { openEditor(entry.host) })
        actions.addView(action(
            if (armedHost == entry.host) "确认删除" else "删除",
            Palette.RED,
        ) {
            if (armedHost == entry.host) {
                armedHost = null
                deleteHost(entry.host)
            } else {
                armedHost = entry.host
                render()
                handler.postDelayed({
                    if (armedHost == entry.host) {
                        armedHost = null
                        if (!closed) render()
                    }
                }, 2600)
            }
        })
        top.addView(actions, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        row.addView(top)

        if (entry.warn != null) {
            row.addView(context.text(entry.warn, 11f, Palette.AMBER))
        } else if (!entry.routed) {
            row.addView(context.text(if (entry.site == null) "未路由" else "站点未启用", 11f, Palette.AMBER))
        }
        if (!expanded) {
            val states = entry.ips.mapNotNull { verdicts["${entry.host}|${it}"] }
            val pending = states.count { it.pending }
            val ok = states.count { !it.pending && it.ok }
            val failed = states.count { !it.pending && !it.ok }
            val state = when {
                pending > 0 -> "$pending 测试中"
                failed > 0 && ok > 0 -> "$ok 可用 · $failed 失败"
                failed > 0 -> "$failed 失败"
                ok > 0 -> "$ok 可用"
                else -> "未测试"
            }
            row.addView(context.text(
                "${entry.ips.size} 个 IP · $state",
                11f,
                Palette.MUTED
            ).apply { setPadding(0, context.dp(2f), 0, 0) })
        }
        return row
    }

    private fun action(label: String, color: Int = Palette.ACCENT, run: () -> Unit): View =
        context.text(label, 11.5f, color, medium = true).apply {
            gravity = Gravity.CENTER
            setPadding(context.dp(10f), context.dp(8f), context.dp(10f), context.dp(8f))
            minHeight = context.dp(36)
            background = context.selectableBorderless()
            clickOnce { run() }
        }

    private fun ipRow(entry: IpEntry, ip: String): View {
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(context.dp(22f), context.dp(8f), context.dp(10f), context.dp(8f))
        }
        row.addView(
            context.monospace(ip, 12.5f, Palette.TEXT_2),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        val verdict = verdicts["${entry.host}|$ip"]
        val label = context.text(
            verdict?.label ?: "未测",
            11.5f,
            when {
                verdict == null || verdict.pending -> Palette.MUTED
                verdict.ok -> Palette.GREEN
                else -> Palette.RED
            }
        ).apply {
            gravity = Gravity.CENTER
            setPadding(context.dp(8f), context.dp(6f), context.dp(8f), context.dp(6f))
            minHeight = context.dp(36)
            background = context.selectableBorderless()
        }
        label.clickOnce { probe(entry.host, ip) }
        row.addView(label)
        val key = "${entry.host}|$ip"
        val armed = armedIp == key
        val remove = context.text(
            "×",
            14f,
            if (armed) Palette.RED else Palette.MUTED,
        ).apply {
            gravity = Gravity.CENTER
            background = context.selectableBorderless()
            contentDescription = if (armed) "再点一次删除" else "删除 IP"
        }
        remove.clickOnce {
            if (armedIp == key) {
                armedIp = null
                deleteIp(entry.host, ip)
            } else {
                armedIp = key
                render()
                handler.postDelayed({
                    if (armedIp == key) {
                        armedIp = null
                        if (!closed) render()
                    }
                }, 2600)
            }
        }
        row.addView(remove, LinearLayout.LayoutParams(context.dp(36f), context.dp(36f)))
        return row
    }

    private fun inlineRow(entry: IpEntry): View {
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(context.dp(14f), context.dp(4f), context.dp(12f), context.dp(6f))
        }
        if (inlineHost == entry.host) {
            val field = EditText(context).apply {
                hint = "输入 IP"
                textSize = 12.5f
                setSingleLine(true)
                inputType = InputType.TYPE_CLASS_TEXT
                setTextColor(Palette.TEXT)
                setHintTextColor(Palette.MUTED)
                background = context.rounded(Palette.SURFACE_HI, 8f, Palette.BORDER, 1f)
                setPadding(context.dp(10f), context.dp(6f), context.dp(10f), context.dp(6f))
                includeFontPadding = false
            }
            inlineField = field
            field.setText(inlineDraft)
            field.setSelection(inlineDraft.length)
            field.addTextChangedListener(object : TextWatcher {
                override fun afterTextChanged(value: Editable?) {
                    inlineDraft = value?.toString().orEmpty()
                }
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            })
            field.setOnEditorActionListener { _, _, _ ->
                commitInline(entry.host)
                true
            }
            row.addView(field, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            row.addView(action("添加") { commitInline(entry.host) })
            row.addView(action("取消") {
                inlineHost = null
                inlineField = null
                inlineDraft = ""
                hideKeyboard()
                // Rebuild after the touch-up; rendering inside the click lets
                // the same tap fall through to the × that takes this row's
                // place and arms a deletion.
                handler.post { if (!closed) render() }
            })
            field.requestFocus()
        } else {
            row.addView(action("＋ 添加一个 IP") {
                inlineHost = entry.host
                inlineDraft = ""
                render()
            })
        }
        return row
    }

    private fun hideKeyboard() {
        val manager = context.getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        manager.hideSoftInputFromWindow(listHost.windowToken, 0)
    }

    private fun commitInline(host: String) {
        val value = inlineField?.text?.toString()?.trim().orEmpty()
        if (value.isEmpty()) return
        val parsed = parseIpTokens(value)
        if (parsed.ips.size != 1) {
            this.host.showSnack("IP 无法解析", error = true)
            return
        }
        val ip = parsed.ips.single()
        // The typed upsert replaces the whole host entry, so the existing
        // addresses must ride along or adding one IP would delete the others.
        val current = entries.firstOrNull { it.host == host }?.ips.orEmpty()
        if (ip in current) {
            this.host.showSnack("这个 IP 已经在列表里", error = true)
            return
        }
        if (current.size >= MAX_IPS_PER_HOST) {
            this.host.showSnack("每个域名最多保存 $MAX_IPS_PER_HOST 个 IP", error = true)
            return
        }
        inlineHost = null
        inlineField = null
        inlineDraft = ""
        hideKeyboard()
        upsert(host, (current + ip).distinct())
    }

    private fun probeHost(entry: IpEntry) {
        for (ip in entry.ips) probe(entry.host, ip)
    }

    private fun probe(hostName: String, ip: String) {
        val key = "$hostName|$ip"
        verdicts[key] = Verdict("测试中…", pending = true)
        render()
        native({ Native.probeUserIp(hostName, ip) }, { payload ->
            verdicts[key] = payload?.let { verdictFromJson(it) } ?: Verdict("失败")
            render()
        })
    }

    private fun verdictFromJson(payload: String): Verdict {
        val json = runCatching { JSONObject(payload) }.getOrNull()
            ?: return Verdict("未知")
        if (json.optBoolean("ok")) {
            val route = when (json.optString("strategy")) {
                "direct" -> " · 直连"
                "ech" -> " · ECH"
                "sni" -> " · 伪装 SNI"
                else -> ""
            }
            return Verdict("${json.optLong("latencyMs")}ms$route", ok = true)
        }
        val label = when (json.optString("reason")) {
            "tcp_timeout", "tls_timeout" -> "超时"
            "tcp_refused" -> "拒绝"
            "tcp_unreachable" -> "不可达"
            "tcp_no_route" -> "无路由"
            "tls_reset" -> "重置"
            "cert_invalid" -> "证书不符"
            "cert_unverifiable", "cert_intercepted" -> "证书异常"
            "ech_profile_mismatch" -> "ECH 配置不适用"
            "not_routed" -> "未启用线路"
            "" -> "未知"
            else -> json.optString("reason")
        }
        return Verdict(label)
    }

    private fun upsert(hostName: String, ips: List<String>) {
        val payload = JSONObject().put("host", hostName).put("ips", JSONArray(ips))
        native({ Native.upsertUserIp(payload.toString()) }, { ok ->
            if (ok != true) {
                host.showSnack(Native.lastError() ?: "保存失败", error = true)
            } else {
                verdicts.keys.removeAll { it.startsWith("$hostName|") }
                expandedHosts.add(hostName)
                probeAfterReload = hostName
                reload()
            }
        })
    }

    private fun deleteIp(hostName: String, ip: String) {
        val kept = entries.firstOrNull { it.host == hostName }?.ips?.filter { it != ip }.orEmpty()
        native({
            if (kept.isEmpty()) {
                Native.removeUserIp(hostName)
            } else {
                Native.upsertUserIp(
                    JSONObject().put("host", hostName).put("ips", JSONArray(kept)).toString()
                )
            }
        }, { ok ->
            if (ok == true) {
                verdicts.remove("$hostName|$ip")
                if (armedIp == "$hostName|$ip") armedIp = null
                reload()
            } else {
                if (armedIp == "$hostName|$ip") armedIp = null
                host.showSnack(Native.lastError() ?: "删除失败", error = true)
                render()
            }
        })
    }

    private fun deleteHost(hostName: String) {
        native({ Native.removeUserIp(hostName) }, { ok ->
            if (ok == true) {
                verdicts.keys.removeAll { it.startsWith("$hostName|") }
                expandedHosts.remove(hostName)
                reload()
                host.showSnack("已删除 $hostName")
            } else {
                host.showSnack(Native.lastError() ?: "删除失败", error = true)
                render()
            }
        })
    }

    private fun openEditor(hostName: String?) {
        val suggestions = host.core.sites
            .asSequence()
            .flatMap { site -> site.domainRules.asSequence().map { it.pattern to site.name } }
            .filter { it.first.isNotBlank() }
            .distinctBy { it.first }
            .sortedWith(compareBy(
                { it.second.lowercase() },
                { it.first.startsWith("*.") },
                { it.first },
            ))
            .toList()
        UserIpsEditor(context, host, hostName, entries, suggestions) { savedHost ->
            expandedHosts.add(savedHost)
            probeAfterReload = savedHost
            reload()
        }.show()
    }

    private fun openImportDialog() {
        val sheet = Sheet(
            context,
            "粘贴导入",
            "一行一条：域名 IP1, IP2 · # 开头为注释"
        )
        val field = EditText(context).apply {
            hint = "github.com 140.82.121.3"
            textSize = 12.5f
            gravity = Gravity.TOP
            minLines = 4
            setTextColor(Palette.TEXT)
            setHintTextColor(Palette.MUTED)
            background = context.rounded(Palette.SURFACE_HI, 12f, Palette.BORDER, 1f)
            setPadding(context.dp(12f), context.dp(10f), context.dp(12f), context.dp(10f))
            includeFontPadding = false
        }
        sheet.add(field, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, context.dp(132f)
        ))
        val summary = context.text("", 11.5f, Palette.MUTED).apply {
            setPadding(0, context.dp(10f), 0, 0)
            visibility = View.GONE
        }
        sheet.add(summary, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        val replaceBox = CheckBox(context).apply {
            text = "清空现有条目后导入"
            textSize = 12.5f
            setTextColor(Palette.TEXT_2)
            buttonTintList = ColorStateList.valueOf(Palette.ACCENT)
            setPadding(0, context.dp(8f), 0, 0)
        }
        sheet.add(replaceBox, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ))

        fun inspect(): JSONObject? {
            val text = field.text?.toString()?.trim().orEmpty()
            if (text.isEmpty()) {
                summary.visibility = View.GONE
                return null
            }
            val preview = runCatching {
                JSONObject(Native.previewUserIps(text, replaceBox.isChecked))
            }.getOrNull()
            if (preview == null || preview.has("error")) {
                summary.text = preview?.optString("error").orEmpty().ifEmpty { "无法读取预览" }
                summary.setTextColor(Palette.RED)
                summary.visibility = View.VISIBLE
                return null
            }
            val entries = preview.optJSONArray("entries") ?: JSONArray()
            val invalid = preview.optJSONArray("invalid")?.length() ?: 0
            val newCount = preview.optInt("newCount", 0)
            val replaceCount = preview.optInt("replaceCount", 0)
            val dropped = preview.optInt("droppedCount", 0)
            val facts = mutableListOf<String>()
            if (newCount > 0) facts += "新增 $newCount"
            if (replaceCount > 0) facts += "覆盖 $replaceCount"
            facts += "共 ${entries.length()} 个域名"
            if (dropped > 0) facts += "忽略 $dropped 个无效地址"
            if (invalid > 0) facts += "$invalid 行无法解析"
            if (preview.optBoolean("overLimit")) facts += "超出数量上限"
            val nodeUnique = mutableListOf<String>()
            for (i in 0 until entries.length()) {
                val entry = entries.optJSONObject(i) ?: continue
                if (!entry.isNull("warn")) nodeUnique += entry.optString("host")
            }
            if (nodeUnique.isNotEmpty()) {
                facts += "节点唯一域名不能替换：${nodeUnique.joinToString("、")}"
            }
            summary.text = facts.joinToString(" · ")
            summary.setTextColor(
                if (invalid > 0 || preview.optBoolean("overLimit") || nodeUnique.isNotEmpty()) {
                    Palette.RED
                } else {
                    Palette.MUTED
                }
            )
            summary.visibility = View.VISIBLE
            return preview
        }

        // Preview as the user types, but only after a short pause: the JSON
        // parser is cheap, the JNI hop is not worth one call per keystroke.
        var previewToken = 0
        fun scheduleInspect() {
            val token = ++previewToken
            handler.postDelayed({
                if (token == previewToken && !closed) inspect()
            }, 220L)
        }
        field.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(value: Editable?) {
                if (value.isNullOrEmpty()) {
                    previewToken++
                    summary.visibility = View.GONE
                } else {
                    scheduleInspect()
                }
            }
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
        replaceBox.setOnCheckedChangeListener { _, _ ->
            if (!field.text.isNullOrEmpty()) scheduleInspect()
        }

        sheet.buttons(
            primaryLabel = "确认导入",
            onPrimary = {
                val preview = inspect() ?: return@buttons
                if ((preview.optJSONArray("invalid")?.length() ?: 0) > 0) return@buttons
                val entries = preview.optJSONArray("entries") ?: JSONArray()
                if (entries.length() == 0) return@buttons
                for (i in 0 until entries.length()) {
                    val entry = entries.optJSONObject(i) ?: continue
                    if (!entry.isNull("warn")) return@buttons
                }
                if (preview.optBoolean("overLimit")) return@buttons
                val text = field.text?.toString()?.trim().orEmpty()
                val replace = replaceBox.isChecked
                sheet.dismiss()
                native({ Native.applyUserIps(JSONObject().put("text", text).put("replace", replace).toString()) }, { result ->
                    val parsed = result?.let { runCatching { JSONObject(it) }.getOrNull() }
                    val ok = parsed?.optBoolean("ok") == true
                    if (!ok) {
                        host.showSnack(
                            parsed?.optString("error").orEmpty().ifEmpty {
                                Native.lastError() ?: "导入失败"
                            },
                            error = true,
                        )
                    } else {
                        reload()
                    }
                })
            },
            secondaryLabel = "取消",
            onSecondary = { sheet.dismiss() },
        )
        sheet.show()
    }
}

/** Full-screen editor: domain, addresses, a pre-save test and one save action. */
private class UserIpsEditor(
    context: Context,
    private val host: Host,
    private val editing: String?,
    private val existing: List<IpEntry>,
    private val suggestions: List<Pair<String, String>>,
    private val onSaved: (String) -> Unit,
) : Dialog(context, R.style.SheetDialog) {
    private val executor = Executors.newSingleThreadExecutor()
    private val handler = android.os.Handler(android.os.Looper.getMainLooper())
    @Volatile private var closed = false
    private lateinit var hostField: AutoCompleteTextView
    private lateinit var ipField: EditText
    private lateinit var resultsHost: LinearLayout
    private lateinit var hint: TextView
    private var draftVerdicts = mutableListOf<Pair<String, Verdict>>()

    init {
        requestWindowFeature(Window.FEATURE_NO_TITLE)
        window?.let {
            it.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            it.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT)
            it.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        }
        setContentView(build())
    }

    override fun dismiss() {
        closed = true
        super.dismiss()
        executor.shutdownNow()
    }

    private fun build(): View {
        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Palette.BG)
        }
        applySystemBarInsets(root)
        val bar = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Palette.SURFACE)
            setPadding(context.dp(6f), context.dp(6f), context.dp(12f), context.dp(6f))
        }
        val back = context.text("‹", 26f, Palette.TEXT).apply {
            gravity = Gravity.CENTER
            background = context.selectableBorderless()
        }
        back.clickOnce { dismiss() }
        bar.addView(back, LinearLayout.LayoutParams(context.dp(40f), context.dp(40f)))
        bar.addView(
            context.text(if (editing == null) "添加手动 IP" else "编辑手动 IP", 17f, Palette.TEXT, medium = true),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        root.addView(bar)

        val scroll = ScrollView(context).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        val body = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(context.dp(16f), context.dp(14f), context.dp(16f), context.dp(16f))
        }
        scroll.addView(body)
        root.addView(scroll, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
        ))

        body.addView(label("域名", top = 16f))
        hostField = AutoCompleteTextView(context).apply {
            hint = "github.com 或 *.example.com"
            textSize = 13f
            setSingleLine(true)
            setTextColor(Palette.TEXT)
            setHintTextColor(Palette.MUTED)
            background = context.rounded(Palette.SURFACE_HI, 10f, Palette.BORDER, 1f)
            setPadding(context.dp(12f), context.dp(9f), context.dp(12f), context.dp(9f))
            includeFontPadding = false
            if (suggestions.isNotEmpty()) {
                setAdapter(ArrayAdapter(context, android.R.layout.simple_dropdown_item_1line, suggestions.map { it.first }))
                threshold = 0
                setOnClickListener { showDropDown() }
            }
        }
        body.addView(hostField)
        hint = context.text("", 11f, Palette.MUTED).apply {
            setPadding(0, context.dp(6f), 0, 0)
        }
        body.addView(hint)
        val pickRow = context.row().apply {
            setPadding(0, context.dp(2f), 0, 0)
        }
        pickRow.addView(View(context), LinearLayout.LayoutParams(0, 1, 1f))
        pickRow.addView(context.text("选择已有域名", 12f, Palette.ACCENT, medium = true).apply {
            setPadding(context.dp(8f), context.dp(6f), 0, context.dp(6f))
            background = context.selectableBorderless()
            clickOnce { openDomainPicker() }
        })
        body.addView(pickRow)

        body.addView(label("IP 地址", top = 16f))
        ipField = input(hintText = "140.82.121.3", singleLine = false)
        ipField.minLines = 4
        body.addView(ipField, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, context.dp(120f)
        ))
        body.addView(context.text("每行一个，最多 16 个；支持 IPv4 / IPv6", 11f, Palette.MUTED).apply {
            setPadding(0, context.dp(6f), 0, 0)
        })
        ipField.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(value: Editable?) {
                draftVerdicts = mutableListOf()
                renderDraft()
            }
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
        val testRow = context.row().apply {
            setPadding(0, context.dp(18f), 0, context.dp(8f))
        }
        testRow.addView(context.text("线路测试", 11f, Palette.TEXT_2), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        val test = context.ghostButton("测试") { testDraft() }
        testRow.addView(test, LinearLayout.LayoutParams(
            context.dp(78f), LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        body.addView(testRow)
        resultsHost = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = context.rounded(Palette.SURFACE_HI, 12f, Palette.BORDER, 1f)
            setPadding(context.dp(12f), context.dp(10f), context.dp(12f), context.dp(10f))
        }
        body.addView(resultsHost)
        renderDraft()

        val footer = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
            setBackgroundColor(Palette.SURFACE)
            setPadding(context.dp(16f), context.dp(10f), context.dp(16f), context.dp(10f))
        }
        footer.addView(
            context.primaryButton("保存并测试") { save() },
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        root.addView(footer)

        editing?.let { fill(it, existing.firstOrNull { e -> e.host == it }?.ips?.joinToString("\n").orEmpty()) }
        return root
    }

    private fun label(value: String, top: Float = 0f): View =
        context.text(value, 11f, Palette.TEXT_2).apply {
            setPadding(0, context.dp(top), 0, context.dp(5f))
        }

    private fun input(hintText: String, singleLine: Boolean): EditText =
        EditText(context).apply {
            hint = hintText
            textSize = 13f
            setSingleLine(singleLine)
            if (!singleLine) {
                gravity = Gravity.TOP
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            }
            setTextColor(Palette.TEXT)
            setHintTextColor(Palette.MUTED)
            background = context.rounded(Palette.SURFACE_HI, 10f, Palette.BORDER, 1f)
            setPadding(context.dp(12f), context.dp(9f), context.dp(12f), context.dp(9f))
            includeFontPadding = false
        }

    private fun fill(hostName: String, ips: String) {
        hostField.setText(hostName)
        ipField.setText(ips)
        hint.text = ""
    }

    private fun openDomainPicker() {
        val sheet = Sheet(context, "选择已有域名", "点一行填入域名")
        val search = EditText(context).apply {
            hint = "搜索域名"
            textSize = 12.5f
            setSingleLine(true)
            setTextColor(Palette.TEXT)
            setHintTextColor(Palette.MUTED)
            background = context.rounded(Palette.SURFACE_HI, 10f, Palette.BORDER, 1f)
            setPadding(context.dp(12f), context.dp(8f), context.dp(12f), context.dp(8f))
            includeFontPadding = false
        }
        sheet.add(search, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, context.dp(40f)
        ))
        val list = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, context.dp(4f), 0, 0)
        }
        sheet.add(list, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ))

        fun render(query: String) {
            list.removeAllViews()
            val shown = suggestions.filter { (domain, site) ->
                query.isEmpty() ||
                    domain.lowercase().contains(query) ||
                    site.lowercase().contains(query)
            }
            if (shown.isEmpty()) {
                list.addView(context.text("没有匹配的域名", 12f, Palette.MUTED).apply {
                    gravity = Gravity.CENTER
                    setPadding(0, context.dp(28f), 0, context.dp(28f))
                })
                return
            }
            shown.forEachIndexed { index, (domain, site) ->
                if (index > 0) list.addView(context.divider())
                val row = context.row().apply {
                    minimumHeight = context.dp(44f)
                    setPadding(context.dp(2f), context.dp(9f), 0, context.dp(9f))
                    background = context.selectableBorderless()
                    clickOnce {
                        hostField.setText(domain)
                        hostField.setSelection(domain.length)
                        sheet.dismiss()
                    }
                }
                row.addView(
                    context.monospace(domain, 12.5f, Palette.TEXT).apply {
                        setPadding(0, 0, context.dp(8f), 0)
                    },
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                )
                row.addView(context.text(site, 10.5f, Palette.MUTED).apply {
                    maxLines = 1
                    ellipsize = android.text.TextUtils.TruncateAt.END
                })
                list.addView(row, LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                ))
            }
        }
        search.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(value: Editable?) {
                render(value?.toString()?.trim()?.lowercase().orEmpty())
            }
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
        render("")
        sheet.show()
    }

    private fun testDraft() {
        val domain = hostField.text?.toString()?.trim().orEmpty()
        val ips = parseIpTokens(ipField.text?.toString().orEmpty()).ips
        if (domain.isEmpty() || ips.isEmpty()) {
            hint.text = "域名和 IP 都要填"
            return
        }
        draftVerdicts = ips.map { it to Verdict("测试中…", pending = true) }.toMutableList()
        renderDraft()
        for (ip in ips) {
            executor.execute {
                val payload = runCatching { Native.probeUserIp(domain, ip) }.getOrNull()
                handler.post {
                    if (closed) return@post
                    val index = draftVerdicts.indexOfFirst { it.first == ip }
                    if (index >= 0) {
                        draftVerdicts[index] = ip to (payload?.let { verdict(it) } ?: Verdict("失败"))
                        renderDraft()
                    }
                }
            }
        }
    }

    private fun verdict(payload: String): Verdict {
        val json = runCatching { JSONObject(payload) }.getOrNull() ?: return Verdict("未知")
        if (json.optBoolean("ok")) {
            val route = when (json.optString("strategy")) {
                "direct" -> " · 直连"
                "ech" -> " · ECH"
                "sni" -> " · 伪装 SNI"
                else -> ""
            }
            return Verdict("${json.optLong("latencyMs")}ms$route", ok = true)
        }
        return Verdict(when (json.optString("reason")) {
            "tcp_timeout", "tls_timeout" -> "超时"
            "tcp_refused" -> "拒绝"
            "tcp_unreachable" -> "不可达"
            "tcp_no_route" -> "无路由"
            "tls_reset" -> "重置"
            "cert_invalid" -> "证书不符"
            "cert_unverifiable", "cert_intercepted" -> "证书异常"
            "ech_profile_mismatch" -> "ECH 配置不适用"
            "not_routed" -> "未启用线路"
            "" -> "未知"
            else -> json.optString("reason")
        })
    }

    private fun renderDraft() {
        resultsHost.removeAllViews()
        if (draftVerdicts.isEmpty()) {
            resultsHost.addView(context.text("填写 IP 后可测试", 11.5f, Palette.MUTED).apply {
                gravity = Gravity.CENTER
                setPadding(0, context.dp(8f), 0, context.dp(8f))
            })
            return
        }
        draftVerdicts.forEachIndexed { index, (ip, verdict) ->
            if (index > 0) resultsHost.addView(context.divider())
            val row = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, context.dp(6f), 0, context.dp(6f))
            }
            row.addView(
                context.monospace(ip, 12f, Palette.TEXT_2),
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
            row.addView(context.text(
                verdict.label, 11.5f,
                when {
                    verdict.pending -> Palette.MUTED
                    verdict.ok -> Palette.GREEN
                    else -> Palette.RED
                }
            ))
            resultsHost.addView(row)
        }
    }

    private fun save() {
        val domain = hostField.text?.toString()?.trim().orEmpty()
        val parsed = parseIpTokens(ipField.text?.toString().orEmpty())
        if (domain.isEmpty() || parsed.ips.isEmpty()) {
            hint.text = "域名和 IP 都要填"
            return
        }
        val target = normalizeUserIpHost(domain)
        if (target == null) {
            hint.text = "域名写法无效"
            return
        }
        val editingTarget = editing?.let { normalizeUserIpHost(it) }
        val sameAsEditing = editingTarget != null && editingTarget == target
        if (!sameAsEditing && existing.any { it.host == target }) {
            hint.text = "$target 已有手动 IP，请直接编辑"
            return
        }
        if (!sameAsEditing && (target == "googlevideo.com"
                || target.endsWith(".googlevideo.com"))
        ) {
            hint.text = "节点唯一域名，不能替换 IP"
            return
        }
        val ignored = parsed.ignored
        val merged = parsed.duplicate
        val truncated = (parsed.ips.size - MAX_IPS_PER_HOST).coerceAtLeast(0)
        val kept = parsed.ips.take(MAX_IPS_PER_HOST)
        val payload = JSONObject()
            .put("host", target)
            .put("ips", JSONArray(kept))
        // Moving the entry in one native write keeps the old key from being
        // left behind when the domain is edited. Use the canonical key, not
        // the raw text, or a pasted URL/uppercase spelling would leave the
        // old entry behind.
        editing?.takeIf { normalizeUserIpHost(it) != target }?.let {
            payload.put("original", it)
        }
        executor.execute {
            val ok = runCatching { Native.upsertUserIp(payload.toString()) }.getOrNull() == true
            handler.post {
                if (closed) return@post
                if (!ok) {
                    hint.text = Native.lastError() ?: "保存失败"
                    return@post
                }
                dismiss()
                onSaved(target)
                val facts = buildList {
                    if (merged > 0) add("合并 $merged 个重复")
                    if (ignored > 0) add("忽略 $ignored 个无效")
                    if (truncated > 0) add("只保留前 $MAX_IPS_PER_HOST 个")
                }
                if (facts.isNotEmpty()) host.showSnack(facts.joinToString(" · "))
            }
        }
    }
}

private val MAX_IPS_PER_HOST: Int by lazy { Native.maxUserIpsPerHost() }

/// The canonical key comes from the core; the UI only maps its empty error
/// sentinel back to `null` for the existing form checks.
private fun normalizeUserIpHost(raw: String): String? =
    Native.normalizeUserIpHost(raw).takeIf { it.isNotEmpty() }

private data class ParsedIps(val ips: List<String>, val ignored: Int, val duplicate: Int)

private fun parseIpTokens(text: String): ParsedIps {
    val json = runCatching { JSONObject(Native.parseUserIpTokens(text)) }.getOrNull()
        ?: return ParsedIps(emptyList(), 0, 0)
    val array = json.optJSONArray("ips") ?: JSONArray()
    return ParsedIps(
        ips = (0 until array.length()).map { array.optString(it) },
        ignored = json.optInt("ignored", 0),
        duplicate = json.optInt("duplicate", 0),
    )
}
