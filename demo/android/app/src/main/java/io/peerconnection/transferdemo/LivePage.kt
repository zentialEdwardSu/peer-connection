package io.peerconnection.transferdemo

import android.app.AlertDialog
import android.text.format.Formatter
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView

internal class LivePage(private val activity: MainActivity, private val model: TransferViewModel) : TransferPage {
    private val root = activity.column().apply { setPadding(activity.dp(24), activity.dp(20), activity.dp(24), activity.dp(20)) }
    override val view: View = root
    private val title = activity.text("", 28f, bold = true)
    private val route = activity.text("", 14f, Colors.quiet)
    private val content = activity.column()
    private val scroll = ScrollView(activity).apply { addView(content) }
    private val illustration = TransferIllustration(activity)
    private val fileCard = activity.column()
    private val savedCard = activity.column()
    private val notice = activity.text("", 16f, Colors.ink).apply { gravity = Gravity.CENTER }
    private val picker = activity.action("选择文件", true) { activity.chooseBook() }
    private var currentFile: FileUi? = null
    private var currentSaved: ReceivedBook? = null
    private var current: DemoScreen.Live? = null

    init {
        root.addFull(activity.row().apply {
            addView(title, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(activity.moreActions("连接操作") {
                buildList {
                    if (current?.candidates?.isNotEmpty() == true) add("切换信道" to ::chooseLink)
                    add("传输历史" to { activity.showHistory() })
                    add("断开连接" to { model.disconnect() })
                }
            })
        })
        root.addFull(route, 4)
        content.addView(illustration, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, activity.dp(180)).apply {
            topMargin = activity.dp(32)
        })
        content.addFull(fileCard, 28)
        content.addFull(savedCard, 24)
        content.addFull(notice, 12)
        root.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        root.addFull(picker)
    }

    override fun render(screen: DemoScreen) {
        val live = screen as DemoScreen.Live
        current = live
        val state = live.session
        title.text = live.label
        route.text = live.currentLink?.label().orEmpty()
        title.contentDescription = "${live.label}，${if (state.connected) "已连接" else "连接中断"}"
        picker.isEnabled = state.ready && state.connected && state.file == null && state.queued == 0
        picker.visibility = if (state.file == null && state.queued == 0) View.VISIBLE else View.GONE
        illustration.visibility = if (state.file == null && state.saved == null && state.queued == 0) View.VISIBLE else View.GONE
        // A successful receipt already appears above the download actions.
        val message = state.notice?.takeUnless { it == state.saved?.let { saved -> "已保存 ${saved.displayName}" } }
        notice.text = message.orEmpty()
        notice.visibility = if (message == null) View.GONE else View.VISIBLE
        if (state.file != currentFile) {
            currentFile = state.file
            showFile(state.file)
        }
        if (state.saved != currentSaved) {
            currentSaved = state.saved
            showSaved(state.saved)
        }
        fileCard.visibility = if (state.file == null) View.GONE else View.VISIBLE
        savedCard.visibility = if (state.saved != null && state.file == null && state.queued == 0) View.VISIBLE else View.GONE
    }

    private fun chooseLink() {
        val candidates = current?.candidates.orEmpty()
        if (candidates.isEmpty()) return
        AlertDialog.Builder(activity).setTitle("切换信道")
            .setItems(candidates.map { it.label() }.toTypedArray()) { _, index -> model.upgrade(candidates[index]) }
            .setNegativeButton("取消", null).show()
    }

    private fun showFile(file: FileUi?) {
        fileCard.removeAllViews()
        if (file == null) return
        fileCard.addFull(activity.text(file.name, 22f, bold = true))
        if (file.phase == FilePhase.ASKING) {
            fileCard.addFull(activity.text(size(file.size), 15f, Colors.quiet), 8)
            fileCard.addFull(activity.row().apply {
                addView(activity.action("拒绝") { model.decideBook(file.id, false) },
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                addView(activity.action("接收", true) { model.decideBook(file.id, true) },
                    LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            }, 24)
            return
        }
        val status = when (file.phase) {
            FilePhase.PREPARING -> "准备文件"
            FilePhase.WAITING -> "等待接收"
            FilePhase.SENDING -> "正在发送"
            FilePhase.RECEIVING -> "正在接收"
            FilePhase.VERIFYING -> "正在校验"
            FilePhase.CANCELLING -> "取消中"
            FilePhase.ASKING -> error("incoming card already rendered")
        }
        fileCard.addFull(activity.text(if (file.size > 0) "$status · ${size(file.bytes)} / ${size(file.size)}" else status,
            15f, Colors.quiet), 10)
        fileCard.addFull(ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = file.size == 0L || file.phase == FilePhase.WAITING
            max = 100
            progress = if (file.size > 0) (file.bytes.toDouble() * 100 / file.size).toInt().coerceIn(0, 100) else 0
            contentDescription = status
        }, 8)
        fileCard.addFull(activity.action("取消") { model.cancelBook() }.apply { isEnabled = file.phase != FilePhase.CANCELLING }, 24)
    }

    private fun showSaved(book: ReceivedBook?) {
        savedCard.removeAllViews()
        if (book == null) return
        savedCard.addFull(activity.text(book.displayName, 22f, bold = true))
        savedCard.addFull(activity.text("已保存", 15f, Colors.quiet), 8)
        savedCard.addFull(activity.action("查看下载") { activity.showDownloads() }, 18)
        savedCard.addFull(activity.action("另存副本") { activity.createCopy(book) }, 4)
    }

    private fun size(bytes: Long) = Formatter.formatShortFileSize(activity, bytes)
}
