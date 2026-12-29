package io.peerconnection.transferdemo

import android.content.Context
import io.peerconnection.android.AndroidDiscoveryOptions
import io.peerconnection.android.AndroidLinkMedium
import io.peerconnection.android.AndroidLinkSelection
import io.peerconnection.android.AndroidNearbyId
import io.peerconnection.android.AndroidPairedPeer

internal data class NearbyRow(
    val id: AndroidNearbyId, val label: String, val peerId: String?, val incoming: Boolean,
    val links: List<AndroidLinkSelection>,
)
internal data class PairedRow(val id: String, val alias: String?, val resume: Boolean)
internal enum class PinMode { NONE, ENTER, DISPLAY }

internal enum class DemoDiscoveryMode(
    val bluetoothOnly: Boolean,
    val classicHost: Boolean,
    val applicationPairing: Boolean,
) {
    MIXED(false, false, false),
    MIXED_APPLICATION(false, false, true),
    BLUETOOTH(true, false, false),
    BLUETOOTH_APPLICATION(true, false, true),
    CLASSIC_HOST(true, true, false),
    CLASSIC_HOST_APPLICATION(true, true, true);

    companion object {
        fun stored(value: String?): DemoDiscoveryMode = entries.firstOrNull { it.name == value } ?: MIXED
    }
}

internal sealed interface DemoScreen {
    data class Discovery(
        val paired: List<PairedRow> = emptyList(),
        val rows: List<NearbyRow> = emptyList(),
        val running: Boolean = false,
        val notice: String? = null,
        val sources: AndroidDiscoveryOptions = AndroidDiscoveryOptions(false, false),
        val availableSources: AndroidDiscoveryOptions = AndroidDiscoveryOptions(false, false),
        val bluetoothOnly: Boolean = false,
    ) : DemoScreen

    data class Verifying(
        val label: String,
        val stage: String,
        val pin: PinMode = PinMode.NONE,
        val pinUntil: Long = 0,
        val needsWirelessApproval: Boolean = false,
        val selectedMedium: AndroidLinkMedium? = null,
    ) : DemoScreen

    data class Live(
        val label: String, val session: SessionUi, val currentLink: AndroidLinkSelection? = null,
        val candidates: List<AndroidLinkSelection> = emptyList(),
    ) : DemoScreen
}

internal fun AndroidLinkSelection.label(): String {
    val mediumName = when (medium) {
        AndroidLinkMedium.LAN -> "局域网"
        AndroidLinkMedium.WIFI_DIRECT -> "Wi-Fi Direct"
        AndroidLinkMedium.HOTSPOT -> "热点"
        AndroidLinkMedium.USB -> "USB"
        AndroidLinkMedium.CLASSIC_BLUETOOTH -> "经典蓝牙"
    }
    return protocol?.let { "$mediumName · ${it.name}" } ?: mediumName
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

internal fun peerBytes(hex: String): ByteArray {
    require(hex.length == 64 && hex.all { it in "0123456789abcdef" })
    return ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
