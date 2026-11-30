package com.hakimi.probe.ui

import android.content.ClipboardManager
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.drawable.ColorDrawable
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView

object TransferSheets {
    fun export(context: Context, host: Host) {
        val sites = host.core.sites.filter { it.custom }
        val selected = sites.mapTo(LinkedHashSet()) { it.id }
        val sheet = Sheet(context, "导出配置", "自定义站点与网络设置，复制为文本", scrollable = false)
        var includeNetwork = false

        val head = context.row().apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, context.dp(14f), 0, context.dp(4f))
        }
        val count = context.text("", 11.5f, Palette.MUTED)
        head.addView(
            context.text("选择站点", 13f, Palette.TEXT_2, medium = true),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        head.addView(count)

        fun refresh() {
            count.text = "已选 ${selected.size} / ${sites.size}"
            count.setTextColor(
                if (selected.isEmpty() && !includeNetwork) Palette.RED else Palette.MUTED
            )
        }

        head.addView(textAction(context, "全选") {
            selected.clear()
            selected.addAll(sites.map { it.id })
            refresh()
        })
        head.addView(textAction(context, "全不选") {
            selected.clear()
            refresh()
        })
        sheet.add(head)

        if (sites.isEmpty()) {
            sheet.add(
                context.text("还没有自定义站点，可只导出网络设置", 12f, Palette.MUTED).apply {
                    setPadding(0, context.dp(10f), 0, 0)
                }
            )
        } else {
            val adapter = SiteAdapter(context, sites, selected) { refresh() }
            val list = ListView(context).apply {
                this.adapter = adapter
                divider = ColorDrawable(Palette.HAIRLINE)
                dividerHeight = context.dp(1f)
                isVerticalScrollBarEnabled = false
                overScrollMode = View.OVER_SCROLL_NEVER
            }
            // Short lists keep the sheet compact; long ones scroll at 42% height.
            val rowHeight = context.dp(54f)
            val maxListHeight = (context.resources.displayMetrics.heightPixels * 0.42f).toInt()
            val listHeight = minOf(sites.size * (rowHeight + context.dp(1f)), maxListHeight)
            sheet.add(
                list,
                LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, listHeight)
                    .apply { topMargin = context.dp(6f) }
            )
        }

        val networkRow = SwitchRow(context, "同时导出网络设置", "DoH、目录、调优项")
        networkRow.onCheckedChange = {
            includeNetwork = it
            refresh()
        }
        sheet.add(networkRow, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = context.dp(4f) })

        sheet.buttons("复制文本", {
            if (selected.isEmpty() && !includeNetwork) {
                host.showSnack("先选择要导出的站点，或勾选网络设置", error = true)
                return@buttons
            }
            host.exportSites(selected.toList(), includeNetwork) { ok, error ->
                if (ok) sheet.dismiss() else host.showSnack(error ?: "导出失败", error = true)
            }
        }, "取消", { sheet.dismiss() })

        refresh()
        sheet.show()
    }

    fun import(context: Context, host: Host) {
        val sheet = Sheet(context, "导入配置", "粘贴另一台设备复制的文本")
        val input = EditText(context).apply {
            setText(clipboardText(context))
            hint = "在这里粘贴文本"
            gravity = Gravity.TOP or Gravity.START
            textSize = 12.5f
            setTextColor(Palette.TEXT)
            setHintTextColor(Palette.MUTED)
            setPadding(context.dp(12f), context.dp(10f), context.dp(12f), context.dp(10f))
            background = context.rounded(Palette.SURFACE_2, 12f, Palette.BORDER_STRONG, 1f)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 8
            maxLines = 14
        }
        sheet.add(
            input,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = context.dp(12f) }
        )

        sheet.add(
            context.text("导入前自动备份当前配置", 11f, Palette.MUTED).apply {
                setPadding(0, context.dp(6f), 0, 0)
            }
        )

        val error = context.text("", 11.5f, Palette.RED).apply {
            setPadding(0, context.dp(8f), 0, 0)
            visibility = View.GONE
        }
        sheet.add(error)

        sheet.buttons("导入", {
            val text = input.text.toString()
            if (text.isBlank()) {
                error.text = "先粘贴配置文本"
                error.visibility = View.VISIBLE
                return@buttons
            }
            error.visibility = View.GONE
            host.importSites(text) { ok, message ->
                if (ok) {
                    sheet.dismiss()
                } else {
                    error.text = message ?: "导入失败"
                    error.visibility = View.VISIBLE
                }
            }
        }, "取消", { sheet.dismiss() })

        sheet.show()
    }

    private fun clipboardText(context: Context): String {
        val manager = context.getSystemService(ClipboardManager::class.java) ?: return ""
        return runCatching {
            manager.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
        }.getOrDefault("")
    }

    private fun textAction(context: Context, label: String, action: () -> Unit): TextView =
        context.text(label, 12f, Palette.ACCENT_DIM, medium = true).apply {
            gravity = Gravity.CENTER
            setPadding(context.dp(10f), context.dp(8f), context.dp(10f), context.dp(8f))
            background = context.selectableBorderless()
            clickOnce { action() }
        }

    private class SiteAdapter(
        private val context: Context,
        private val sites: List<SiteInfo>,
        private val selected: MutableSet<String>,
        private val onChange: () -> Unit,
    ) : BaseAdapter() {
        override fun getCount(): Int = sites.size

        override fun getItem(position: Int): SiteInfo = sites[position]

        override fun getItemId(position: Int): Long = position.toLong()

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val site = sites[position]
            val row = context.row().apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(context.dp(16f), context.dp(10f), context.dp(14f), context.dp(10f))
                background = context.selectableBackground()
                isClickable = true
            }
            val texts = context.column()
            texts.addView(context.text(site.name, 14.5f, Palette.TEXT, medium = true))
            val domains = buildString {
                append("${site.rawDomainCount} 个域名")
                if (site.hidden) append(" · 已隐藏")
            }
            texts.addView(
                context.text(domains, 11f, Palette.MUTED).apply {
                    setPadding(0, context.dp(2f), 0, 0)
                }
            )
            row.addView(
                texts,
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
            val box = CheckBox(context).apply {
                isChecked = site.id in selected
                buttonTintList = ColorStateList.valueOf(Palette.ACCENT)
                setOnCheckedChangeListener { _, checked ->
                    if (checked) selected += site.id else selected -= site.id
                    onChange()
                }
            }
            row.addView(box)
            row.setOnClickListener { box.isChecked = !box.isChecked }
            return row
        }
    }
}
