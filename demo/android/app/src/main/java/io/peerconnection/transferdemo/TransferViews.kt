package io.peerconnection.transferdemo

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

internal object Colors {
    val paper = Color.rgb(250, 249, 247)
    val card = Color.WHITE
    val ink = Color.rgb(25, 25, 25)
    val quiet = Color.rgb(85, 85, 85)
    val leaf = Color.rgb(28, 28, 28)
    val pale = Color.rgb(236, 236, 236)
    val line = Color.rgb(220, 220, 220)
    val orange = Color.rgb(132, 77, 23)
}

internal fun Context.dp(value: Int) = (value * resources.displayMetrics.density + .5f).toInt()

internal fun Context.rounded(color: Int, radius: Int = 18, border: Boolean = false) = GradientDrawable().apply {
    setColor(color)
    cornerRadius = dp(radius).toFloat()
    if (border) setStroke(dp(1), Colors.line)
}

internal fun Context.column() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
internal fun Context.row() = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }

internal fun Context.text(content: String, size: Float = 16f, color: Int = Colors.ink, bold: Boolean = false) = TextView(this).apply {
    text = content
    textSize = size
    setTextColor(color)
    if (bold) typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
    setLineSpacing(dp(2).toFloat(), 1f)
}

internal fun Context.action(label: String, primary: Boolean = false, callback: () -> Unit) = Button(this).apply {
    text = label
    isAllCaps = false
    textSize = 15f
    minHeight = dp(48)
    minimumHeight = dp(48)
    setTextColor(if (primary) Color.WHITE else Colors.ink)
    backgroundTintList = ColorStateList(arrayOf(intArrayOf(-android.R.attr.state_enabled), intArrayOf()),
        intArrayOf(Colors.line, if (primary) Colors.leaf else Colors.pale))
    setOnClickListener { callback() }
}

internal fun Context.block() = column().apply {
    background = rounded(Colors.card, border = true)
    val inset = dp(16)
    setPadding(inset, inset, inset, inset)
}

internal fun LinearLayout.addFull(view: View, marginTop: Int = 0) = addView(view,
    LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
        topMargin = context.dp(marginTop)
    })

/** Draws digits without creating a String, saving view state, or using the clipboard. */
internal class SecretDigits(context: Context) : View(context) {
    private val brush = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Colors.ink
        textAlign = Paint.Align.CENTER
        typeface = Typeface.MONOSPACE
    }
    private val characters = CharArray(6)
    private var length = 0
    private var revealed = false

    init {
        isSaveEnabled = false
        contentDescription = "配对码"
        importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO
        background = context.rounded(Colors.pale)
    }

    fun show(digits: ByteArray?, count: Int, reveal: Boolean) {
        characters.fill('\u0000')
        length = count.coerceIn(0, 6)
        digits?.let { for (index in 0 until minOf(it.size, length)) characters[index] = it[index].toInt().toChar() }
        revealed = reveal
        contentDescription = "配对码，$length 位"
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        brush.textSize = minOf(width / 9f, height * .62f)
        val spacing = brush.textSize * 1.04f
        val middle = width / 2f
        val baseline = height / 2f - (brush.ascent() + brush.descent()) / 2f
        for (index in 0..5) {
            val x = middle + (index - 2.5f) * spacing + if (index > 2) spacing * .15f else -spacing * .15f
            if (index < length && revealed && characters[index] != '\u0000') {
                canvas.drawText(characters, index, 1, x, baseline, brush)
            } else {
                canvas.drawText(if (index < length) "•" else "–", x, baseline, brush)
            }
        }
    }

    override fun onDetachedFromWindow() {
        characters.fill('\u0000')
        super.onDetachedFromWindow()
    }
}

/** A single overflow entry keeps secondary actions off the main navigation. */
internal fun Context.moreActions(description: String, entries: () -> List<Pair<String, () -> Unit>>) =
    Button(this).apply {
        text = "⋯"
        contentDescription = description
        textSize = 25f
        minWidth = dp(48)
        minimumWidth = dp(48)
        minHeight = dp(48)
        minimumHeight = dp(48)
        setTextColor(Colors.ink)
        background = rounded(Colors.paper)
        setOnClickListener {
            val actions = entries()
            android.widget.PopupMenu(context, this).apply {
                actions.forEachIndexed { index, entry -> menu.add(0, index, index, entry.first) }
                setOnMenuItemClickListener { item -> actions[item.itemId].second(); true }
                show()
            }
        }
    }

/** Simple device outlines occupy the quiet area of an idle page. */
internal class TransferIllustration(context: Context) : View(context) {
    private val ink = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Colors.ink
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
        strokeWidth = 2f
    }

    init { importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO }

    override fun onDraw(canvas: Canvas) {
        val scale = minOf(width / 240f, height / 136f)
        canvas.save()
        canvas.translate((width - 240 * scale) / 2f, (height - 136 * scale) / 2f)
        canvas.scale(scale, scale)
        canvas.drawRoundRect(17f, 32f, 117f, 100f, 5f, 5f, ink)
        canvas.drawLine(17f, 88f, 117f, 88f, ink)
        canvas.drawLine(67f, 100f, 67f, 111f, ink)
        canvas.drawLine(44f, 112f, 90f, 112f, ink)
        canvas.drawRoundRect(162f, 28f, 210f, 112f, 7f, 7f, ink)
        canvas.drawLine(178f, 104f, 194f, 104f, ink)
        canvas.drawLine(126f, 58f, 151f, 58f, ink)
        canvas.drawLine(145f, 52f, 151f, 58f, ink)
        canvas.drawLine(145f, 64f, 151f, 58f, ink)
        canvas.drawLine(151f, 81f, 126f, 81f, ink)
        canvas.drawLine(132f, 75f, 126f, 81f, ink)
        canvas.drawLine(132f, 87f, 126f, 81f, ink)
        canvas.restore()
    }
}
