package io.peerconnection.transferdemo

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView

internal interface TransferPage {
    val view: View
    fun render(screen: DemoScreen)
    fun close() = Unit
}

internal class DiscoveryPage(private val activity: MainActivity, private val model: TransferViewModel) : TransferPage {
    private val root = activity.column().apply {
        setPadding(activity.dp(24), activity.dp(20), activity.dp(24), activity.dp(20))
    }
    override val view: View = root
    private val body = activity.column()
    private val scroll = ScrollView(activity).apply { addView(body) }
    private val illustration = TransferIllustration(activity)
    private val status = activity.text("", 18f, Colors.ink, bold = true).apply { gravity = Gravity.CENTER }
    private val nearby = activity.column()
    private var latest: Pair<List<PairedRow>, List<NearbyRow>>? = null
    private var current = DemoScreen.Discovery()
    private val primary = activity.action("查找设备", true) {
        if (current.running) model.discovery(DiscoveryAction.Refresh)
        else activity.startDiscovery()
    }

    init {
        root.addFull(activity.row().apply {
            addView(activity.text("Mercury", 34f, bold = true), LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(activity.moreActions("设备与设置") {
                buildList {
                    add("设备管理" to { activity.pairedDevices() })
                    add("传输历史" to { activity.showHistory() })
                    if (current.running) add("停止查找" to { model.disconnect("已停止查找") })
                }
            })
        })
        body.addView(illustration, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, activity.dp(150)).apply {
            topMargin = activity.dp(34)
        })
        body.addFull(status, 12)
        body.addFull(nearby, 20)
        root.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        root.addFull(primary, 8)
    }

    override fun render(screen: DemoScreen) {
        val data = screen as DemoScreen.Discovery
        current = data
        primary.text = if (data.running) "刷新" else "查找设备"
        status.text = data.notice ?: when {
            data.running && data.rows.isEmpty() -> "查找设备…"
            data.running -> ""
            else -> "待命"
        }
        status.visibility = if (status.text.isEmpty()) View.GONE else View.VISIBLE
        illustration.visibility = if (data.rows.isEmpty() && data.paired.isEmpty()) View.VISIBLE else View.GONE
        val rows = data.paired to data.rows
        if (latest == rows) return
        latest = rows
        nearby.removeAllViews()
        if (data.paired.isNotEmpty()) {
            nearby.addFull(activity.text("已配对", 15f, Colors.quiet, bold = true))
            for (paired in data.paired) {
                val matches = data.rows.filter { it.peerId == paired.id }
                val available = matches.singleOrNull()
                val label = paired.alias ?: "设备 ${paired.id.take(8).uppercase()}"
                val detail = if (available?.incoming == true) "连接请求"
                    else if (available != null) "在线" else if (data.running) "未发现" else "未查找"
                addDevice(label, detail, available)
            }
        }
        val fresh = data.rows.filter { row -> data.paired.none { it.id == row.peerId } }
        if (fresh.isNotEmpty()) {
            nearby.addFull(activity.text("附近设备", 15f, Colors.quiet, bold = true), 16)
            for (row in fresh) addDevice(row.label, if (row.incoming) "连接请求" else "配对", row)
        }
    }

    private fun addDevice(label: String, detail: String, row: NearbyRow?) {
        val action = activity.action("$label    $detail") {
            row?.let { model.discovery(DiscoveryAction.Select(it.id)) }
        }.apply {
            gravity = Gravity.START or Gravity.CENTER_VERTICAL
            isEnabled = row != null
            contentDescription = "$label，$detail"
        }
        nearby.addFull(action, 6)
    }
}
