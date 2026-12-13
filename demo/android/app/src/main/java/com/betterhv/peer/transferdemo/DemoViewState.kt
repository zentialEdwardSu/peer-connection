package com.betterhv.peer.transferdemo

import android.content.Context
import com.betterhv.peer.android.AndroidHandoffInfo
import com.betterhv.peer.android.AndroidHandoffNetwork
import com.betterhv.peer.android.AndroidPairedPeer

internal data class NearbyRow(val id: Long, val label: String, val status: String, val signal: String, val available: Boolean)
internal data class PairedRow(val id: String, val alias: String?, val resume: Boolean)
internal enum class PinMode { NONE, ENTER, DISPLAY }

internal sealed interface DemoScreen {
    data class Discovery(
        val network: AndroidHandoffNetwork? = null,
        val ownMark: String? = null,
        val rows: List<NearbyRow> = emptyList(),
        val running: Boolean = false,
        val incoming: Boolean = false,
        val notice: String? = null,
    ) : DemoScreen

    data class Verifying(
        val network: AndroidHandoffNetwork,
        val label: String,
        val stage: String,
        val pin: PinMode = PinMode.NONE,
        val pinUntil: Long = 0,
        val needsWirelessApproval: Boolean = false,
    ) : DemoScreen

    data class Live(val info: AndroidHandoffInfo, val label: String, val session: SessionUi) : DemoScreen
}

internal class DeviceAliases(context: Context) {
    private val values = context.getSharedPreferences("paired-aliases", Context.MODE_PRIVATE)
    fun alias(peer: ByteArray): String? = values.getString(peer.toHex(), null)
    fun rows(peers: List<AndroidPairedPeer>): List<PairedRow> = peers.map { PairedRow(it.peerId.toHex(), alias(it.peerId), it.canResume) }
    fun rename(id: String, text: String) {
        val alias = text.trim()
        require(alias.length <= 64 && alias.codePoints().noneMatch(BookFormat::invisibleNameCodePoint)) { "名称最多 64 个字符" }
        values.edit().apply { if (alias.isEmpty()) remove(id) else putString(id, alias) }.apply()
    }
    fun forget(id: String) { values.edit().remove(id).apply() }
}

internal val goLabelPattern = Regex("[A-Za-z0-9_-]{1,13}")

internal fun peerBytes(hex: String): ByteArray {
    require(hex.length == 64 && hex.all { it in "0123456789abcdef" })
    return ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
