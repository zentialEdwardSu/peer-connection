package com.betterhv.peer.transferdemo

import android.os.SystemClock
import com.betterhv.peer.android.AndroidDiscoveryCandidate
import com.betterhv.peer.android.AndroidDiscoveryEvent
import com.betterhv.peer.android.AndroidDiscoverySession
import com.betterhv.peer.android.AndroidHandoffNetwork
import com.betterhv.peer.android.AndroidIncomingBleLink
import com.betterhv.peer.android.AndroidPeerSdk
import com.betterhv.peer.android.AndroidSelectedBle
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

internal data class DiscoverySelection(val radio: AndroidSelectedBle, val expected: ByteArray?, val title: String)

internal class DiscoveryWorkflow(
    private val network: AndroidHandoffNetwork,
    private val aliases: DeviceAliases,
    private val actions: Channel<DiscoveryAction>,
    private val publish: (DemoScreen.Discovery) -> Unit,
) {
    private data class Candidate(val radio: AndroidDiscoveryCandidate, val seen: Long, val matches: DiscoveryMatches) {
        fun authentication(now: Long) = matches.authentication(now, radio.hint.canPair, radio.hint.canResume)
    }
    private data class Directed(val mark: String, val peer: ByteArray?, val until: Long)

    suspend fun select(sdk: AndroidPeerSdk): DiscoverySelection {
        val pages = (sdk.pairedPeers().count { it.canResume } + 1) / 2
        while (true) {
            currentCoroutineContext().ensureActive()
            val discovery = sdk.startDiscovery(network)
            var consumed = false
            try {
                val selected = scan(discovery, pages) { consumed = true }
                if (selected != null) return selected
            } finally {
                if (!consumed) withContext(NonCancellable) { discovery.shutdown() }
            }
        }
    }

    private suspend fun scan(discovery: AndroidDiscoverySession, pages: Int, consume: () -> Unit): DiscoverySelection? {
        val seen = LinkedHashMap<Long, Candidate>()
        var incoming: AndroidIncomingBleLink? = null
        var incomingAt = 0L
        var directed: Directed? = null
        var page = 0
        var rotated = SystemClock.elapsedRealtime()
        var paged = rotated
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
                            val history = seen[id]?.matches?.takeIf { it.nonce == radio.hint.nonce }
                                ?: DiscoveryMatches(radio.hint.nonce, now)
                            history.observe(radio.hint.hasMorePages, radio.possiblePeerIds)
                            seen[id] = Candidate(radio, now, history)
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
            val own = discovery.advertisedHint
            if (incoming != null && now - incomingAt >= 15_000) return null
            if (incoming == null && own != null) {
                when {
                    directed?.let { it.until <= now } == true -> {
                        discovery.updateAdvertising()
                        directed = null
                        page = 0
                        paged = now
                        notice = "邀请已过期"
                    }
                    directed == null && now - rotated >= 60_000 -> {
                        discovery.updateAdvertising(rotateNonce = true)
                        rotated = now
                        paged = now
                        page = 0
                    }
                    directed == null && own.hasMorePages && pages > 1 && now - paged >= 3_000 -> {
                        page = (page + 1) % pages
                        discovery.updateAdvertising(page = page)
                        paged = now
                    }
                }
            }

            val candidates = seen.values.filter { candidate ->
                val hint = candidate.radio.hint
                now - candidate.seen < 15_000 && !hint.android && hint.network == network && hint.nonce != own?.nonce &&
                    (hint.directedTarget == null || hint.directedTarget == own?.nonce?.toUShort()?.toInt())
            }
            val duplicates = candidates.groupingBy { it.radio.hint.nonce.toUShort() }.eachCount()
            val rows = candidates.map { entry ->
                val mark = mark(entry.radio.hint.nonce, duplicates[entry.radio.hint.nonce.toUShort()] != 1)
                val authentication = entry.authentication(now)
                val peer = (authentication as? DiscoveryAuthentication.Resume)?.peer
                val age = (now - entry.seen).coerceAtLeast(0) / 1_000
                val auth = capability(authentication)
                val status = when {
                    age >= 8 -> "$age 秒前出现"
                    entry.radio.hint.directedTarget != null -> "邀请你 · $auth"
                    else -> "$auth · $age 秒前"
                }
                val label = peer?.let(aliases::alias)?.let { "$it · $mark" } ?: "附近设备 $mark"
                NearbyRow(entry.radio.id.value, label, status, signal(entry.radio.rssi),
                    incoming == null && age < 8 && allowed(entry.radio, authentication, own?.canBePeripheral == true))
            }
            publish(DemoScreen.Discovery(network, discovery.advertisedHint?.nonce?.let { mark(it, false) }, rows, true,
                incoming != null, directed?.let { "已邀请 ${it.mark}，等待对方连接" } ?: notice))

            when (val action = actions.tryReceive().getOrNull()) {
                null -> Unit
                DiscoveryAction.Reject -> if (incoming != null) return null
                DiscoveryAction.Refresh -> if (incoming == null) {
                    if (own == null) return null
                    discovery.updateAdvertising(rotateNonce = true)
                    directed = null
                    rotated = now
                    paged = now
                    page = 0
                    seen.clear()
                    notice = null
                }
                DiscoveryAction.Accept -> incoming?.let { link ->
                    consume()
                    return DiscoverySelection(discovery.accept(link), directed?.peer, directed?.mark ?: "附近设备")
                }
                is DiscoveryAction.Select -> if (incoming == null) {
                    val row = rows.firstOrNull { it.id == action.id && it.available } ?: continue
                    val entry = checkNotNull(seen[row.id])
                    val candidate = entry.radio
                    val paired = when (val authentication = entry.authentication(now)) {
                        is DiscoveryAuthentication.Resume -> authentication.peer
                        DiscoveryAuthentication.Pair -> null
                        else -> continue
                    }
                    if (network == AndroidHandoffNetwork.LAN) {
                        consume()
                        return DiscoverySelection(discovery.select(candidate), paired, row.label)
                    }
                    discovery.updateAdvertising(targetNonce = candidate.hint.nonce.toUShort(), targetPeerId = paired)
                    directed = Directed(mark(candidate.hint.nonce, false), paired, now + 15_000)
                }
            }
        }
    }

    private fun allowed(candidate: AndroidDiscoveryCandidate, authentication: DiscoveryAuthentication, canGo: Boolean): Boolean {
        val hint = candidate.hint
        if (network == AndroidHandoffNetwork.LAN && !hint.canBePeripheral || network == AndroidHandoffNetwork.P2P && !canGo) return false
        return authentication is DiscoveryAuthentication.Resume || authentication == DiscoveryAuthentication.Pair
    }

    private fun capability(authentication: DiscoveryAuthentication): String = when (authentication) {
        DiscoveryAuthentication.Conflict -> "标记冲突，请刷新"
        is DiscoveryAuthentication.Resume -> "可能是已配对设备"
        DiscoveryAuthentication.Wait -> "正在识别"
        DiscoveryAuthentication.Pair -> "可首次配对"
        DiscoveryAuthentication.Unavailable -> "需要已有配对记录"
    }

    private fun signal(rssi: Int?): String = when {
        rssi == null -> "信号未知"
        rssi >= -59 -> "信号强"
        rssi >= -77 -> "信号中等"
        else -> "信号较弱"
    }

    private fun mark(nonce: UInt, full: Boolean): String = nonce.toString(16).padStart(8, '0').let { if (full) it else it.takeLast(4) }.uppercase()
}
