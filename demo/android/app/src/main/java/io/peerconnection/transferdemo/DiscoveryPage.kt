package io.peerconnection.transferdemo

import android.app.AlertDialog
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import io.peerconnection.android.AndroidLinkSelection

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
    private val primary = activity.action(activity.discoveryStartLabel, true) {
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
                    if (current.running) {
                        add("发现来源" to ::discoverySources)
                        add("停止查找" to { model.disconnect("已停止查找") })
                    } else {
                        add("自动发现（默认）" to { activity.startDiscovery(DemoDiscoveryMode.MIXED) })
                        add("自动发现（蓝牙应用配对）" to { activity.startDiscovery(DemoDiscoveryMode.MIXED_APPLICATION) })
                        add("仅用蓝牙查找" to { activity.startDiscovery(DemoDiscoveryMode.BLUETOOTH) })
                        add("仅用蓝牙查找（应用配对）" to {
                            activity.startDiscovery(DemoDiscoveryMode.BLUETOOTH_APPLICATION)
                        })
                        add("等待经典蓝牙连接" to { activity.startDiscovery(DemoDiscoveryMode.CLASSIC_HOST) })
                        add("等待经典蓝牙连接（应用配对）" to {
                            activity.startDiscovery(DemoDiscoveryMode.CLASSIC_HOST_APPLICATION)
                        })
                    }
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
        primary.text = if (data.running) "刷新" else activity.discoveryStartLabel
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
            row?.let {
                val links = it.links.groupBy(AndroidLinkSelection::medium).flatMap { (medium, choices) ->
                    listOf(AndroidLinkSelection(medium)) + choices.filter { choice -> choice.protocol != null }
                }
                AlertDialog.Builder(activity).setTitle("选择连接信道")
                    .setItems(links.map(AndroidLinkSelection::label).toTypedArray()) { _, index ->
                        model.discovery(DiscoveryAction.Select(it.id, links[index]))
                    }
                    .setNegativeButton("取消", null).show()
            }
        }.apply {
            gravity = Gravity.START or Gravity.CENTER_VERTICAL
            isEnabled = row?.links?.isNotEmpty() == true
            contentDescription = "$label，$detail"
        }
        nearby.addFull(action, 6)
    }

    private fun discoverySources() {
        val active = current.sources
        val available = current.availableSources
        val labels = ArrayList<String>()
        val enabled = ArrayList<Boolean>()
        val update = ArrayList<(Boolean) -> Unit>()
        var next = active
        if (available.ble) {
            labels.add("低功耗蓝牙")
            enabled.add(active.ble)
            update.add { next = next.copy(ble = it) }
        }
        if (available.udp) {
            labels.add("局域网")
            enabled.add(active.udp)
            update.add { next = next.copy(udp = it) }
        }
        if (available.classic) {
            labels.add("经典蓝牙查询")
            enabled.add(active.classic)
            update.add { next = next.copy(classic = it) }
        }
        AlertDialog.Builder(activity).setTitle("发现来源")
            .setMultiChoiceItems(labels.toTypedArray(), enabled.toBooleanArray()) { _, index, checked ->
                update[index](checked)
            }
            .setPositiveButton("应用") { _, _ -> model.discovery(DiscoveryAction.Sources(next)) }
            .setNegativeButton("取消", null).show()
    }
}
