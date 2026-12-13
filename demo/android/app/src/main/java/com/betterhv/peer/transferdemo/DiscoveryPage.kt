package com.betterhv.peer.transferdemo

import android.text.InputType
import android.view.View
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import com.betterhv.peer.android.AndroidHandoffNetwork

internal interface TransferPage {
    val view: View
    fun render(screen: DemoScreen)
    fun close() = Unit
}

internal class DiscoveryPage(private val activity: MainActivity, private val model: TransferViewModel) : TransferPage {
    private val root = activity.column().apply { setPadding(activity.dp(20), activity.dp(18), activity.dp(20), activity.dp(24)) }
    override val view = ScrollView(activity).apply { isFillViewport = true; addView(root) }
    private val marker = activity.text("", 20f, bold = true)
    private val description = activity.text("", 14f, Colors.quiet)
    private val notice = activity.text("", 14f, Colors.orange)
    private val nearby = activity.column()
    private val advanced = activity.block()
    private val label = EditText(activity).apply {
        setSingleLine()
        hint = "例如 NoteLink"
        setText(model.rememberedLabel)
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        isSaveEnabled = false
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
    }
    private val remember = CheckBox(activity).apply { text = "记住此标签"; isChecked = model.rememberedLabel.isNotEmpty() }
    private val error = activity.text("", 13f, Colors.orange)
    private var showAdvanced = false
    private var latest: List<NearbyRow>? = null
    private var selectedNetwork: AndroidHandoffNetwork? = null
    private val lan = activity.action("LAN 同一网络", primary = true) { activity.startNetwork(AndroidHandoffNetwork.LAN) }
    private val p2p = activity.action("P2P 临时直连", primary = true) { startDirect() }
    private val refresh = activity.action("刷新") { model.discovery(DiscoveryAction.Refresh) }
    private val stop = activity.action("停止") { model.disconnect("已停止发现") }
    private val editLabel = activity.action("直连高级设置") {
        showAdvanced = !showAdvanced
        showAdvancedIfAllowed()
    }

    init {
        root.addFull(activity.text("近传", 34f, bold = true))
        root.addFull(activity.text("与附近设备交换文字和电子书", 16f, Colors.quiet), 4)
        val choices = activity.row().apply {
            addView(lan, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = activity.dp(5) })
            addView(p2p, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        }
        root.addFull(choices, 16)
        val utilities = activity.row().apply {
            addView(activity.action("已配对设备") { activity.pairedDevices() })
            addView(activity.action("权限设置") { activity.appSettings() })
        }
        root.addFull(utilities, 5)
        root.addFull(editLabel, 3)
        advanced.addFull(activity.text("本机直连网络标签", 16f, bold = true))
        advanced.addFull(activity.text("可留空。标签对附近设备可见，请勿填写姓名或配对码。", 14f, Colors.quiet), 4)
        advanced.addFull(label, 5)
        advanced.addFull(error)
        advanced.addFull(remember)
        advanced.addFull(activity.action("应用标签并重新发现") { startDirect() }, 5)
        root.addFull(advanced, 7)
        val presence = activity.block().apply {
            addFull(marker)
            addFull(description, 4)
            addFull(activity.row().apply { addView(refresh); addView(stop) }, 8)
        }
        root.addFull(presence, 12)
        root.addFull(notice, 8)
        root.addFull(activity.text("附近设备", 21f, bold = true), 16)
        root.addFull(nearby, 8)
    }

    override fun render(screen: DemoScreen) {
        val data = screen as DemoScreen.Discovery
        selectedNetwork = data.network
        lan.isEnabled = !data.running || data.network != AndroidHandoffNetwork.LAN
        p2p.isEnabled = !data.running || data.network != AndroidHandoffNetwork.P2P
        refresh.isEnabled = data.running && !data.incoming
        stop.isEnabled = data.running
        showAdvancedIfAllowed()
        marker.text = data.ownMark?.let { "本机标记  $it" } ?: if (data.running) "查找附近设备" else "选择连接方式"
        description.text = when {
            data.running && data.ownMark != null -> "正在查找，也可被发现"
            data.running -> "正在查找附近设备"
            else -> "LAN 使用当前 Wi-Fi。P2P 建立临时直连网络。"
        }
        notice.text = data.notice.orEmpty()
        notice.visibility = if (data.notice == null) View.GONE else View.VISIBLE
        if (latest == data.rows) return
        latest = data.rows
        nearby.removeAllViews()
        if (data.rows.isEmpty()) {
            nearby.addFull(activity.text("尚无设备出现。等待来连或让对方选择相同连接方式。", 15f, Colors.quiet))
        }
        for (device in data.rows) {
            val card = activity.block()
            card.addFull(activity.text(device.label, 18f, bold = true))
            card.addFull(activity.text("${device.status} · ${device.signal}", 14f, Colors.quiet), 4)
            card.addFull(activity.action(if (data.network == AndroidHandoffNetwork.P2P) "邀请连接" else "连接", primary = true) {
                model.discovery(DiscoveryAction.Select(device.id))
            }.apply { isEnabled = device.available }, 6)
            nearby.addFull(card, 7)
        }
    }

    private fun showAdvancedIfAllowed() {
        val direct = selectedNetwork == AndroidHandoffNetwork.P2P
        editLabel.visibility = if (direct) View.VISIBLE else View.GONE
        advanced.visibility = if (direct && showAdvanced) View.VISIBLE else View.GONE
    }

    private fun startDirect() {
        val value = label.text.toString().takeIf { it.isNotEmpty() }
        if (value != null && !goLabelPattern.matches(value)) {
            showAdvanced = true
            error.text = "仅限 1–13 个 ASCII 字母、数字、下划线或连字符"
            showAdvancedIfAllowed()
            activity.feedback(error.text.toString())
            return
        }
        error.text = ""
        model.rememberLabel(value.takeIf { remember.isChecked })
        activity.startNetwork(AndroidHandoffNetwork.P2P, value)
    }
}
