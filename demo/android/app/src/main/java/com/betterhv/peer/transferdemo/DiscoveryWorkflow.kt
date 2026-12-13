package com.betterhv.peer.transferdemo

import android.os.SystemClock
import com.betterhv.peer.android.AndroidBleRole
import com.betterhv.peer.android.AndroidDiscoveryAuthentication
import com.betterhv.peer.android.AndroidDiscoveryCandidate
import com.betterhv.peer.android.AndroidDiscoveryEvent
import com.betterhv.peer.android.AndroidDiscoverySession
import com.betterhv.peer.android.AndroidDiscoveryTarget
import com.betterhv.peer.android.AndroidHandoffNetwork
import com.betterhv.peer.android.AndroidHandoffSession
import com.betterhv.peer.android.AndroidHandoffStage
import com.betterhv.peer.android.AndroidIncomingBleLink
import com.betterhv.peer.android.AndroidPeerSdk
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

internal sealed interface DiscoveryAction {
    data class Select(val id: Long) : DiscoveryAction
    data object Accept : DiscoveryAction
    data object Reject : DiscoveryAction
    data object Refresh : DiscoveryAction
}

internal class DiscoveryWorkflow(
    private val network: AndroidHandoffNetwork,
    private val aliases: DeviceAliases,
    private val actions: Channel<DiscoveryAction>,
    private val publish: (DemoScreen.Discovery) -> Unit,
) {
    private data class Candidate(val radio: AndroidDiscoveryCandidate, val seen: Long)
    private data class Selection(val target: AndroidDiscoveryTarget, val title: String)

    suspend fun connect(
        sdk: AndroidPeerSdk,
        onSelected: (AndroidBleRole, String, Boolean) -> Unit,
        enterInvitation: suspend () -> ByteArray?,
        displayInvitation: suspend (ByteArray) -> Boolean,
        onStage: suspend (AndroidHandoffStage) -> Unit,
    ): AndroidHandoffSession {
        while (true) {
            currentCoroutineContext().ensureActive()
            val discovery = sdk.startDiscovery(network)
            try {
                val selected = scan(discovery) ?: continue
                onSelected(selected.target.role, selected.title, discovery.possiblePeerId(selected.target) != null)
                return discovery.connect(selected.target, enterInvitation, displayInvitation, onStage)
            } finally {
                withContext(NonCancellable) { discovery.shutdown() }
            }
        }
    }

    private suspend fun scan(discovery: AndroidDiscoverySession): Selection? {
        val seen = LinkedHashMap<Long, Candidate>()
        var incoming: AndroidIncomingBleLink? = null
        var incomingAt = 0L
        var directedMark: String? = null
        var notice: String? = null
        while (true) {
            currentCoroutineContext().ensureActive()
            if (incoming == null) {
                // Drain queued events before handling a tap so an already queued incoming subscription wins the slot.
                for (index in 0..32) {
                    when (val event = discovery.nextEvent(if (index == 0) 180 else 1)) {
                        null -> break
                        is AndroidDiscoveryEvent.Candidate -> {
                            val radio = event.candidate
                            val id = radio.id.value
                            val now = SystemClock.elapsedRealtime()
                            if (seen.size == 32 && id !in seen) seen.remove(seen.keys.first())
                            seen[id] = Candidate(radio, now)
                        }
                        is AndroidDiscoveryEvent.Incoming -> {
                            incoming = event.link
                            incomingAt = SystemClock.elapsedRealtime()
                            break
                        }
                        is AndroidDiscoveryEvent.Failed -> error("蓝牙发现已停止（${event.reason.name}）")
                        is AndroidDiscoveryEvent.Started -> Unit
                    }
                }
            } else {
                delay(80)
            }

            val now = SystemClock.elapsedRealtime()
            if (incoming != null && now - incomingAt >= 15_000) return null
            if (incoming == null) {
                discovery.maintainAdvertising()
                if (directedMark != null && !discovery.hasDirectedInvitation) {
                    directedMark = null
                    notice = "邀请已过期"
                }
            }

            val candidates = seen.values.filter { candidate ->
                now - candidate.seen < 15_000 && !candidate.radio.hint.android && discovery.isVisible(candidate.radio)
            }
            val duplicates = candidates.groupingBy { it.radio.hint.nonce.toUShort() }.eachCount()
            val rows = candidates.map { entry ->
                val mark = mark(entry.radio.hint.nonce, duplicates[entry.radio.hint.nonce.toUShort()] != 1)
                val age = (now - entry.seen).coerceAtLeast(0) / 1_000
                val auth = capability(entry.radio.authentication)
                val status = when {
                    age >= 8 -> "$age 秒前出现"
                    entry.radio.isDirectedInvitation -> "邀请你 · $auth"
                    else -> "$auth · $age 秒前"
                }
                val label = entry.radio.possiblePeerId?.let(aliases::alias)?.let { "$it · $mark" } ?: "附近设备 $mark"
                NearbyRow(entry.radio.id.value, label, status, signal(entry.radio.rssi),
                    incoming == null && age < 8 && discovery.canSelect(entry.radio))
            }
            publish(DemoScreen.Discovery(network, discovery.advertisedHint?.nonce?.let { mark(it, false) }, rows, true,
                incoming != null, directedMark?.let { "已邀请 $it，等待对方连接" } ?: notice))

            when (val action = actions.tryReceive().getOrNull()) {
                null -> Unit
                DiscoveryAction.Reject -> if (incoming != null) return null
                DiscoveryAction.Refresh -> if (incoming == null) {
                    if (discovery.advertisedHint == null) return null
                    discovery.refreshAdvertising()
                    directedMark = null
                    seen.clear()
                    notice = null
                }
                DiscoveryAction.Accept -> incoming?.let { link ->
                    return Selection(link, directedMark ?: "附近设备")
                }
                is DiscoveryAction.Select -> if (incoming == null) {
                    val row = rows.firstOrNull { it.id == action.id && it.available } ?: continue
                    val entry = checkNotNull(seen[row.id])
                    val candidate = entry.radio
                    if (network == AndroidHandoffNetwork.LAN) {
                        return Selection(candidate, row.label)
                    }
                    discovery.invite(candidate)
                    directedMark = mark(candidate.hint.nonce, false)
                }
            }
        }
    }

    private fun capability(authentication: AndroidDiscoveryAuthentication): String = when (authentication) {
        AndroidDiscoveryAuthentication.RESUME -> "可能是已配对设备"
        AndroidDiscoveryAuthentication.WAITING -> "正在识别"
        AndroidDiscoveryAuthentication.PAIR -> "可首次配对"
        AndroidDiscoveryAuthentication.UNAVAILABLE -> "暂不可连接"
    }

    private fun signal(rssi: Int?): String = when {
        rssi == null -> "信号未知"
        rssi >= -59 -> "信号强"
        rssi >= -77 -> "信号中等"
        else -> "信号较弱"
    }

    private fun mark(nonce: UInt, full: Boolean): String = nonce.toString(16).padStart(8, '0').let { if (full) it else it.takeLast(4) }.uppercase()
}
