package com.hakimi.probe.ui

import android.app.AlertDialog
import android.content.Context
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import com.hakimi.probe.Native
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

private data class UserIpEntry(
    val host: String,
    val ips: List<String>,
    val group: String?,
    val warn: String?,
)

private data class UserIpGroupUi(
    val name: String,
    val entries: MutableList<UserIpEntry>,
)

/**
 * 全高管理弹层：分组列表 + 搜索 + 行展开 + 添加 / 导入 / 探测。数据一律来自
 * `Native.userIps()` 的同一 JSON；改动后整表重取再重渲，探测结果保存在会话内。
 */
class UserIpsSheet(
    context: Context,
    private val host: Host,
) : Sheet(context, "自定义 IP", "优先于目录；候选耗尽仍走 DoH 兜底") {
    private val executor = Executors.newSingleThreadExecutor()
    private val handler = android.os.Handler(android.os.Looper.getMainLooper())
    private var entries: List<UserIpEntry> = emptyList()
    private val results = mutableMapOf<String, String>()
    private val openEntries = mutableSetOf<String>()
    private val armed = mutableSetOf<String>()
    private var search = ""
    private lateinit var entriesContainer: LinearLayout

    init {
        buildSearch()
        entriesContainer = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
        }
        body.addView(entriesContainer, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        buildActionRow()
        buttons(
            "添加条目",
            { openAddDialog() },
            "导入 / 导出",
            { openImportDialog() },
        )
    }

    override fun show() {
        super.show()
        reload()
    }

    private fun <T> native(block: () -> T, done: (T?) -> Unit) {
        executor.execute {
            val value = runCatching { block() }.getOrNull()
            handler.post { done(value) }
        }
    }

    private fun reload(scrollKeep: Boolean = false) {
        val offset = if (scrollKeep) scrollOffset() else 0
        native({ Native.userIps() }, { payload ->
            payload?.let {
                entries = parseHosts(it)
                render()
            }
            if (scrollKeep) scrollTo(offset)
        })
    }

    private fun parseHosts(payload: String): List<UserIpEntry> {
        val root = JSONObject(payload)
        val hosts = root.optJSONArray("hosts") ?: return emptyList()
        val list = ArrayList<UserIpEntry>(hosts.length())
        for (index in 0 until hosts.length()) {
            val item = hosts.getJSONObject(index)
            val ips = item.optJSONArray("ips") ?: JSONArray()
            list.add(
                UserIpEntry(
                    host = item.optString("host"),
                    ips = (0 until ips.length()).map { ips.optString(it) },
                    group = item.optString("group").takeIf { it != "null" && it.isNotEmpty() },
                    warn = item.optString("warn").takeIf { it != "null" && it.isNotEmpty() },
                )
            )
        }
        return list
    }

    private fun buildSearch() {
        val field = inputField("搜索域名或站点，回车过滤", singleLine = true)
        field.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(value: Editable?) {
                search = value?.toString()?.trim() ?: ""
                render()
            }

            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })
        body.addView(field, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
 ).apply { setMargins(context.dp(16f), context.dp(4f), context.dp(16f), 0) })
    }

    private fun buildActionRow() {
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END or Gravity.CENTER_VERTICAL
            setPadding(context.dp(16f), context.dp(8f), context.dp(16f), 0)
        }
        row.addView(context.text("复制全部", 13.5f, Palette.ACCENT, medium = true).apply {
            setPadding(context.dp(10f), context.dp(10f), context.dp(10f), context.dp(10f))
            background = context.selectableBorderless()
            clickOnce {
                val text = entries.joinToString("\n") { entry ->
                    "${entry.host} ${entry.ips.joinToString(", ")}"
                }
                host.copy(text, "自定义 IP")
            }
        })
        body.addView(row, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
    }

    private fun render() {
        val query = search.lowercase()
        val groups = ArrayList<UserIpGroupUi>()
        for (entry in entries) {
            if (query.isNotEmpty() &&
                !entry.host.lowercase().contains(query) &&
                !(entry.group ?: "未分组").lowercase().contains(query)
            ) {
                continue
            }
            val name = entry.group ?: "未分组"
            val group = groups.find { it.name == name }
            if (group == null) {
                groups.add(UserIpGroupUi(name, mutableListOf(entry)))
            } else {
                group.entries.add(entry)
            }
        }
        val ordered = groups.sortedBy { if (it.name == "未分组") 1 else 0 }

        entriesContainer.removeAllViews()
        if (ordered.isEmpty()) {
            entriesContainer.addView(
                context.text(
                    if (entries.isEmpty()) "还没有自定义条目。目录 IP 随版本更新，这里可以覆盖个别域名的 IP。"
                    else "没有匹配「$search」的条目",
                    12f,
                    Palette.MUTED,
                ).apply {
                    gravity = Gravity.CENTER
                    setPadding(0, context.dp(40f), 0, context.dp(40f))
                },
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
            )
            return
        }
        for (group in ordered) {
            val summary = group.entries.sumOf { entry -> entry.ips.size }
            entriesContainer.addView(sectionRow("${group.name} · ${group.entries.size} 条 · $summary IP"))
            for (entry in group.entries) {
                entriesContainer.addView(entryRow(entry))
            }
        }
    }

    private fun sectionRow(label: String): View = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(context.dp(16f), context.dp(14f), context.dp(16f), context.dp(6f))
        addView(
            context.text(label, 13f, Palette.TEXT_2, medium = true),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
    }

    private fun entryRow(entry: UserIpEntry): View {
        val open = entry.host in openEntries
        val col = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
        }
        val head = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(context.dp(16f), context.dp(10f), context.dp(12f), context.dp(10f))
            background = context.selectableBackground()
            addView(
                context.monospace(entry.host, 13.5f, Palette.TEXT).apply {
                    includeFontPadding = true
                },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
            addView(context.text("${entry.ips.size} IP", 10.5f, Palette.MUTED))
            val deleteLabel = if (entry.host in armed) "确认删除" else "删除"
            val delete = context.text(deleteLabel, 12f, Palette.RED, medium = true).apply {
                setPadding(context.dp(12f), context.dp(6f), context.dp(4f), context.dp(6f))
                background = context.selectableBorderless()
            }
            delete.clickOnce {
                if (entry.host in armed) {
                    armed.remove(entry.host)
                    native({ Native.removeUserIp(entry.host) }, { _ ->
                        results.keys.removeAll { key -> key.startsWith("${entry.host}|") }
                        reload(scrollKeep = true)
                        host.showSnack("已删除 ${entry.host}")
                    })
                } else {
                    armed.add(entry.host)
                    render()
                }
            }
            addView(delete)
            clickOnce {
                if (open) openEntries.remove(entry.host) else openEntries.add(entry.host)
                render()
            }
        }
        col.addView(head, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        if (!open) {
            col.addView(context.divider(16f), LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                context.dp(1f)
            ))
            return col
        }
        entry.warn?.let { warn ->
            col.addView(
                context.text(warn, 11.5f, Palette.AMBER).apply {
                    setPadding(context.dp(16f), 0, context.dp(16f), context.dp(6f))
                },
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
            )
        }
        for (ip in entry.ips) {
            col.addView(ipRow(entry, ip))
        }
        col.addView(context.divider(16f), LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            context.dp(1f)
        ))
        return col
    }

    private fun ipRow(entry: UserIpEntry, ip: String): View {
        val key = "${entry.host}|$ip"
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(context.dp(28f), context.dp(6f), context.dp(12f), context.dp(6f))
        }
        row.addView(
            context.monospace(ip, 12.5f, Palette.TEXT_2),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        val verdict = results[key] ?: "未测"
        val color = when {
            verdict.startsWith("✓") -> Palette.GREEN
            verdict == "未测" || verdict == "测试中…" -> Palette.MUTED
            verdict.startsWith("⚠") -> Palette.AMBER
            else -> Palette.RED
        }
        row.addView(context.text(verdict, 11.5f, color).apply {
            setPadding(0, 0, context.dp(8f), 0)
        })
        val test = context.text("测试", 12f, Palette.ACCENT, medium = true).apply {
            setPadding(context.dp(10f), context.dp(6f), context.dp(6f), context.dp(6f))
            background = context.selectableBorderless()
        }
        test.clickOnce {
            results[key] = "测试中…"
            render()
            native({ Native.probeUserIp(entry.host, ip) }, { payload ->
                payload?.let {
                    results[key] = verdictFromJson(it)
                    render()
                }
            })
        }
        row.addView(test)
        val remove = context.text("×", 14f, Palette.MUTED).apply {
            setPadding(context.dp(8f), context.dp(4f), context.dp(8f), context.dp(4f))
            background = context.selectableBorderless()
        }
        remove.clickOnce {
            if (entry.ips.size <= 1) {
                native({ Native.removeUserIp(entry.host) }, { _ ->
                    results.keys.removeAll { key -> key.startsWith("${entry.host}|") }
                    reload(scrollKeep = true)
                })
            } else {
                native({ Native.applyUserIps(minusOne(entry.host, entry.ips, ip)) }, { _ ->
                    results.remove(key)
                    reload(scrollKeep = true)
                })
            }
        }
        row.addView(remove)
        return row
    }

    private fun minusOne(host: String, ips: List<String>, drop: String): String {
        val kept = ips.filter { it != drop }
        return if (kept.isEmpty()) {
            JSONObject().put("text", "")
        } else {
            JSONObject().put("text", "$host ${kept.joinToString(", ")}")
        }.put("replace", false).toString()
    }

    private fun verdictFromJson(payload: String): String {
        val json = runCatching { JSONObject(payload) }.getOrNull() ?: return "✗ 未知"
        return if (json.optBoolean("ok")) {
            "✓ 握手 ${json.optLong("latencyMs")}ms"
        } else {
            when (json.optString("reason")) {
                "tcp_timeout", "tls_timeout" -> "✗ 超时"
                "tcp_refused" -> "✗ 拒绝"
                "tcp_unreachable" -> "✗ 不可达"
                "tls_reset" -> "✗ 重置"
                "cert_invalid" -> "⚠ 证书不符"
                "" -> "✗ 未知"
                else -> "✗ ${json.optString("reason")}"
            }
        }
    }

    // ---- 添加 ----

    private fun openAddDialog() {
        val container = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(context.dp(20f), context.dp(12f), context.dp(20f), 0)
        }
        container.addView(context.text("域名（精确或 *.后缀）", 11.5f, Palette.TEXT_2))
        val hostField = inputField("github.com 或 *.example.com", singleLine = true)
        container.addView(hostField, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = context.dp(4f) })
        container.addView(context.text("IP 列表（逗号、空格或换行分隔）", 11.5f, Palette.TEXT_2).apply {
            setPadding(0, context.dp(12f), 0, 0)
        })
        val ipsField = inputField("140.82.121.3, 140.82.121.4", singleLine = false)
        container.addView(ipsField, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = context.dp(4f) })
        val warning = context.text("", 11.5f, Palette.AMBER).apply {
            setPadding(0, context.dp(8f), 0, 0)
            visibility = View.GONE
        }
        container.addView(warning)

        val dialog = AlertDialog.Builder(context)
            .setTitle("添加条目")
            .setView(container)
            .setNegativeButton("取消", null)
            .setPositiveButton("保存并测试", null)
            .create()

        fun currentWarn(): String? {
            val host = hostField.text.toString().trim()
            val ips = ipsField.text.toString().trim()
            if (host.isEmpty() || ips.isEmpty()) return null
            val payload = runCatching { Native.importUserIps("$host $ips") }.getOrNull()
                ?: return null
            return JSONObject(payload)
                .optJSONArray("entries")?.optJSONObject(0)
                ?.optString("warn")?.takeIf { it.isNotEmpty() }
        }

        ipsField.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(value: Editable?) {
                executor.execute {
                    val warn = runCatching { currentWarn() }.getOrNull()
                    handler.post {
                        warning.text = warn ?: ""
                        warning.visibility = if (warn == null) View.GONE else View.VISIBLE
                    }
                }
            }

            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })

        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).clickOnce {
                val name = hostField.text.toString().trim()
                val ips = ipsField.text.toString().trim()
                if (name.isEmpty() || ips.isEmpty()) {
                    host.showSnack("域名和 IP 都要填", error = true)
                    return@clickOnce
                }
                executor.execute {
                    // The node-unique verdict comes from the same core parser
                    // the import preview uses, so both paths cannot disagree.
                    val warn = runCatching { Native.importUserIps("$name $ips") }.getOrNull()
                        ?.let {
                            JSONObject(it)
                                .optJSONArray("entries")?.optJSONObject(0)
                                ?.optString("warn")?.takeIf { text -> text.isNotEmpty() }
                        }
                    if (!warn.isNullOrEmpty()) {
                        handler.post { host.showSnack("节点唯一域名不建议替换", error = true) }
                        return@execute
                    }
                    val json = JSONObject().put("host", name).put(
                        "ips",
                        JSONArray(ips.split(Regex("[,，;；\\s]+")).filter { it.isNotEmpty() })
                    )
                    val ok = runCatching { Native.upsertUserIp(json.toString()) }.getOrDefault(false)
                    val error = if (ok) "" else runCatching { Native.lastError() }.getOrDefault("")
                    handler.post {
                        if (ok) {
                            dialog.dismiss()
                            reload()
                            host.showSnack("已保存，测试中")
                        } else {
                            host.showSnack(error.ifEmpty { "保存失败" }, error = true)
                        }
                    }
                }
            }
        }
        dialog.show()
    }

    // ---- 导入 / 导出 ----

    private fun openImportDialog() {
        val container = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(context.dp(20f), context.dp(12f), context.dp(20f), 0)
        }
        container.addView(
            context.text(
                "一行一条：域名 IP1, IP2 · # 开头为注释 · 与已有域名相同则整条替换",
                11.5f,
                Palette.TEXT_2,
            )
        )
        val field = inputField("github.com 140.82.121.3", singleLine = false)
        container.addView(field, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = context.dp(8f) })
        val preview = context.text("", 12f, Palette.TEXT_2).apply {
            setPadding(0, context.dp(8f), 0, 0)
        }
        container.addView(preview)
        val replaceRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, context.dp(8f), 0, 0)
        }
        val replaceBox = android.widget.CheckBox(context)
        replaceRow.addView(replaceBox)
        replaceRow.addView(
            context.text("清空现有条目后导入（整表替换）", 12.5f, Palette.TEXT_2),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        container.addView(replaceRow)

        val dialog = AlertDialog.Builder(context)
            .setTitle("导入")
            .setView(container)
            .setNegativeButton("取消", null)
            .setPositiveButton("确认导入", null)
            .create()

        fun describePreview(json: JSONObject): String {
            val invalid = json.optJSONArray("invalid")?.length() ?: 0
            var text = "新增 ${json.optInt("newCount")} · 替换 ${json.optInt("replaceCount")}" +
                (if (invalid > 0) " · $invalid 行无法解析" else "")
            if (json.optBoolean("overLimit")) {
                text += " · 超出 4096 上限，应用会被拒绝"
            }
            val entries = json.optJSONArray("entries") ?: JSONArray()
            for (index in 0 until entries.length()) {
                val warn = entries.optJSONObject(index)?.optString("warn")
                if (!warn.isNullOrEmpty()) {
                    text += "\n⚠ ${entries.optJSONObject(index)?.optString("host")}：$warn"
                }
            }
            return text
        }

        fun updatePreview(text: String) {
            if (text.isBlank()) {
                preview.text = ""
                return
            }
            executor.execute {
                val payload = runCatching { Native.importUserIps(text) }.getOrNull() ?: return@execute
                handler.post {
                    val json = runCatching { JSONObject(payload) }.getOrNull() ?: return@post
                    preview.text = describePreview(json)
                }
            }
        }
        field.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(value: Editable?) = updatePreview(value?.toString() ?: "")
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
        })

        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).clickOnce {
                val text = field.text.toString()
                if (text.isBlank()) {
                    host.showSnack("没有可导入的内容", error = true)
                    return@clickOnce
                }
                executor.execute {
                    // The import path enforces the same node-unique verdict as
                    // the add dialog, from the same parser.
                    val pre = runCatching { Native.importUserIps(text) }.getOrNull()
                    val blocked = pre?.let {
                        runCatching {
                            JSONObject(it).optJSONArray("entries").let { list ->
                                (0 until list.length()).any { index ->
                                    !list.optJSONObject(index)?.optString("warn").isNullOrEmpty()
                                }
                            }
                        }.getOrDefault(false)
                    } == true
                    if (blocked) {
                        handler.post { host.showSnack("节点唯一域名不建议替换", error = true) }
                        return@execute
                    }
                    val json = JSONObject()
                        .put("text", text)
                        .put("replace", replaceBox.isChecked)
                    val payload = runCatching { Native.applyUserIps(json.toString()) }
                        .getOrDefault("{\"ok\":false,\"error\":\"native error\"}")
                    val result = runCatching { JSONObject(payload) }.getOrNull()
                    val ok = result?.optBoolean("ok") == true
                    val error = result?.optString("error") ?: ""
                    handler.post {
                        if (ok) {
                            dialog.dismiss()
                            reload()
                            host.showSnack("已导入 ${result?.optInt("count") ?: 0} 条")
                        } else {
                            host.showSnack(error.ifEmpty { "导入失败" }, error = true)
                        }
                    }
                }
            }
        }
        dialog.show()
    }

    /** SiteEditorSheet 的输入框样式：SURFACE_HI 底、8px 圆角。 */
    private fun inputField(hint: String, singleLine: Boolean): EditText =
        EditText(context).apply {
            setHint(hint)
            setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(Palette.TEXT)
            setHintTextColor(Palette.MUTED)
            background = context.rounded(Palette.SURFACE_HI, 10f, Palette.BORDER, 1f)
            setPadding(context.dp(12f), context.dp(10f), context.dp(12f), context.dp(10f))
            isSingleLine = singleLine
            if (!singleLine) {
                minLines = 3
                gravity = Gravity.TOP or Gravity.START
            }
        }
}
