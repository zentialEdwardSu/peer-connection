package com.betterhv.peer.transferdemo

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.text.format.Formatter
import android.view.Gravity
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import com.betterhv.peer.android.AndroidHandoffNetwork

internal class LivePage(private val activity: MainActivity, private val model: TransferViewModel) : TransferPage {
    private val root = activity.column().apply { setPadding(activity.dp(18), activity.dp(10), activity.dp(18), activity.dp(12)) }
    override val view: View = root
    private val title = activity.text("", 24f, bold = true)
    private val route = activity.text("", 14f, Colors.quiet)
    private val messages = activity.column()
    private val content = activity.column().apply { setPadding(0, activity.dp(6), 0, activity.dp(6)) }
    private val scroll = ScrollView(activity).apply { isFillViewport = false; addView(content) }
    private val fileCard = activity.block()
    private val savedCard = activity.block()
    private val notice = activity.text("", 14f, Colors.quiet)
    private val editor = EditText(activity).apply {
        hint = "输入文字"
        minLines = 1
        maxLines = 4
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
        isSaveEnabled = false
        setSelectAllOnFocus(false)
        setText(model.draft)
        addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(text: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(text: CharSequence?, start: Int, before: Int, count: Int) { model.draft = text?.toString().orEmpty() }
            override fun afterTextChanged(text: Editable?) = Unit
        })
    }
    private val send = activity.action("发送", true) {
        val text = editor.text.toString()
        if (text.isEmpty()) return@action
        if (runCatching { DemoProtocol.utf8(text).size in 1..8192 && '\u0000' !in text }.getOrDefault(false)) {
            model.sendText(text)
            editor.text.clear()
        } else activity.feedback("文字最多 8192 个 UTF‑8 字节")
    }
    private val picker = activity.action("选择电子书") { activity.chooseBook() }
    private var shownLines: List<ChatLine>? = null
    private var currentFile: FileUi? = null
    private var currentSaved: ReceivedBook? = null

    init {
        val header = activity.row().apply {
            addView(title, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(activity.action("断开") { model.disconnect() })
        }
        root.addFull(header)
        root.addFull(route)
        content.addFull(messages, 3)
        content.addFull(fileCard, 8)
        content.addFull(savedCard, 8)
        content.addFull(notice, 8)
        root.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        root.addFull(activity.row().apply {
            addView(editor, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(send)
        })
        root.addFull(picker)
    }

    override fun render(screen: DemoScreen) {
        val live = screen as DemoScreen.Live
        val state = live.session
        title.text = live.label
        route.text = buildString {
            append(if (live.info.network == AndroidHandoffNetwork.P2P) "P2P" else "LAN")
            append(" · ").append(live.info.carrier.name)
            live.info.frequencyMhz?.let { append(" · ").append(it).append(" MHz") }
        }
        send.isEnabled = state.ready && state.connected
        picker.isEnabled = state.ready && state.connected && state.file == null
        notice.text = state.notice.orEmpty()
        notice.visibility = if (state.notice == null) View.GONE else View.VISIBLE
        if (shownLines != state.lines) {
            shownLines = state.lines
            showChat(state.lines)
            scroll.post { scroll.smoothScrollTo(0, content.bottom) }
        }
        if (state.file != currentFile) {
            val previous = currentFile
            currentFile = state.file
            showFile(state.file)
            if (previous?.id != state.file?.id || previous?.phase == FilePhase.ASKING) scroll.post { scroll.smoothScrollTo(0, content.bottom) }
        }
        if (state.saved != currentSaved) {
            currentSaved = state.saved
            showSaved(state.saved)
            scroll.post { scroll.smoothScrollTo(0, content.bottom) }
        }
        fileCard.visibility = if (state.file == null) View.GONE else View.VISIBLE
        savedCard.visibility = if (state.saved == null) View.GONE else View.VISIBLE
    }

    private fun showChat(lines: List<ChatLine>) {
        messages.removeAllViews()
        if (lines.isEmpty()) messages.addFull(activity.text("已验证连接。可发送文字或选择电子书。", 15f, Colors.quiet), 8)
        for (line in lines) {
            val panel = activity.text(line.text, 16f).apply {
                background = activity.rounded(if (line.own) Colors.pale else Colors.card, radius = 16, border = !line.own)
                val pad = activity.dp(12)
                setPadding(pad, pad, pad, pad)
                minimumHeight = activity.dp(48)
                maxWidth = (activity.resources.displayMetrics.widthPixels * .80).toInt()
                setOnClickListener {
                    val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("文字消息", line.text))
                    activity.feedback("已复制文字")
                }
            }
            messages.addView(panel, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                .apply { topMargin = activity.dp(7); gravity = if (line.own) Gravity.END else Gravity.START })
        }
    }

    private fun showFile(file: FileUi?) {
        fileCard.removeAllViews()
        if (file == null) return
        fileCard.addFull(activity.text(file.name, 17f, bold = true))
        if (file.phase == FilePhase.ASKING) {
            val kind = runCatching { BookFormat.name(file.name).kind.wire.uppercase() }.getOrDefault("")
            fileCard.addFull(activity.text("$kind · ${size(file.size)} · 保存到下载/PeerDemo", 14f, Colors.quiet), 5)
            fileCard.addFull(activity.row().apply {
                addView(activity.action("接收", true) { model.decideBook(file.id, true) })
                addView(activity.action("拒绝") { model.decideBook(file.id, false) })
            }, 8)
            return
        }
        val status = when (file.phase) {
            FilePhase.PREPARING -> "正在检查并准备文件"
            FilePhase.WAITING -> "等待传输许可"
            FilePhase.SENDING -> "正在发送"
            FilePhase.RECEIVING -> "正在接收"
            FilePhase.VERIFYING -> "正在独立校验"
            FilePhase.CANCELLING -> "取消中"
            FilePhase.ASKING -> error("incoming card already rendered")
        }
        fileCard.addFull(activity.text(if (file.size > 0) "$status · ${size(file.bytes)} / ${size(file.size)}" else status,
            14f, Colors.quiet), 5)
        fileCard.addFull(ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = file.size == 0L || file.phase == FilePhase.WAITING
            max = 100
            progress = if (file.size > 0) (file.bytes * 100 / file.size).toInt().coerceIn(0, 100) else 0
            contentDescription = status
        }, 6)
        fileCard.addFull(activity.action("取消文件传输") { model.cancelBook() }.apply { isEnabled = file.phase != FilePhase.CANCELLING }, 4)
    }

    private fun showSaved(book: ReceivedBook?) {
        savedCard.removeAllViews()
        if (book == null) return
        savedCard.addFull(activity.text("已保存 ${book.displayName}", 17f, bold = true))
        savedCard.addFull(activity.text("下载/PeerDemo · ${size(book.offer.size)}", 14f, Colors.quiet), 5)
        savedCard.addFull(activity.row().apply {
            addView(activity.action("查看下载") { activity.showDownloads() })
            addView(activity.action("另存副本") { activity.createCopy(book) })
        }, 7)
    }

    private fun size(bytes: Long) = Formatter.formatShortFileSize(activity, bytes)
}
