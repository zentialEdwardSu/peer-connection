package com.betterhv.peer.transferdemo

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView

internal class VerificationPage(private val activity: MainActivity, private val model: TransferViewModel) : TransferPage {
    private val root = activity.column().apply { setPadding(activity.dp(22), activity.dp(22), activity.dp(22), activity.dp(22)) }
    override val view = ScrollView(activity).apply { isFillViewport = true; addView(root) }
    private val title = activity.text("验证连接", 30f, bold = true)
    private val label = activity.text("", 15f, Colors.quiet)
    private val stage = activity.text("", 18f, bold = true)
    private val secret = SecretDigits(activity)
    private val deadline = activity.text("", 14f, Colors.quiet)
    private val actionPanel = activity.column()
    private val confirmNetwork = activity.block()
    private val code = ByteArray(6)
    private val timer = Handler(Looper.getMainLooper())
    private var count = 0
    private var mode = PinMode.NONE
    private var until = 0L
    private var reveal = false

    private val tick = object : Runnable {
        override fun run() {
            if (mode == PinMode.NONE) return
            val left = (until - SystemClock.elapsedRealtime()).coerceAtLeast(0)
            deadline.text = "剩余 ${(left + 999) / 1000} 秒"
            if (left == 0L) model.disconnect("配对码已过期") else timer.postDelayed(this, 250)
        }
    }

    init {
        root.addFull(title)
        root.addFull(label, 5)
        root.addFull(stage, 14)
        root.addView(secret, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, activity.dp(74)).apply { topMargin = activity.dp(18) })
        root.addFull(deadline, 5)
        root.addFull(actionPanel, 8)
        confirmNetwork.addFull(activity.text("允许创建本机 Wi-Fi 直连网络？", 17f, bold = true))
        confirmNetwork.addFull(activity.text("此会话将尝试保留现有 Wi-Fi。", 14f, Colors.quiet), 4)
        confirmNetwork.addFull(activity.row().apply {
            addView(activity.action("允许", true) { model.approveWireless(true) })
            addView(activity.action("拒绝") { model.approveWireless(false) })
        }, 8)
        root.addFull(confirmNetwork, 10)
        root.addFull(activity.action("取消连接") { model.disconnect() }, 16)
    }

    override fun render(screen: DemoScreen) {
        val verify = screen as DemoScreen.Verifying
        label.text = verify.label
        stage.text = verify.stage
        confirmNetwork.visibility = if (verify.needsWirelessApproval) View.VISIBLE else View.GONE
        until = verify.pinUntil
        if (mode != verify.pin) {
            code.fill(0)
            count = 0
            reveal = false
            mode = verify.pin
            rebuildControls()
        }
        val usesPin = mode != PinMode.NONE
        secret.visibility = if (usesPin) View.VISIBLE else View.GONE
        deadline.visibility = if (usesPin) View.VISIBLE else View.GONE
        renderDigits()
        timer.removeCallbacks(tick)
        if (usesPin) timer.post(tick)
    }

    private fun rebuildControls() {
        actionPanel.removeAllViews()
        if (mode == PinMode.DISPLAY) {
            val toggle = activity.action("显示配对码") { reveal = !reveal; renderDigits() }
            actionPanel.addFull(toggle)
            return
        }
        if (mode != PinMode.ENTER) return
        val rows = listOf(listOf("1", "2", "3"), listOf("4", "5", "6"), listOf("7", "8", "9"), listOf("删除", "0", "确认"))
        for (row in rows) actionPanel.addFull(activity.row().apply {
            for (key in row) addView(activity.action(key, primary = key == "确认") { keyPressed(key) },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = activity.dp(4) })
        })
    }

    private fun keyPressed(key: String) {
        when (key) {
            "确认" -> if (count == 6) {
                val selected = code.copyOf()
                code.fill(0)
                count = 0
                model.submitCode(selected)
            }
            "删除" -> if (count > 0) code[--count] = 0
            else -> if (count < 6) code[count++] = key.single().code.toByte()
        }
        renderDigits()
    }

    private fun renderDigits() {
        if (mode == PinMode.DISPLAY) {
            val actual = model.displayCode()
            secret.show(actual, actual?.size ?: 0, reveal)
            actual?.fill(0)
            (actionPanel.getChildAt(0) as? android.widget.Button)?.text = if (reveal) "隐藏配对码" else "显示配对码"
        } else secret.show(code, count, mode == PinMode.ENTER)
    }

    override fun close() {
        timer.removeCallbacks(tick)
        code.fill(0)
        count = 0
        secret.show(null, 0, false)
    }
}
