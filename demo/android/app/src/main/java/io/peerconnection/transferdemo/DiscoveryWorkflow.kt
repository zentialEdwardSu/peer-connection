package io.peerconnection.transferdemo

import android.os.SystemClock
import io.peerconnection.android.AndroidDiscoveryOptions
import io.peerconnection.android.AndroidDiscoverySource
import io.peerconnection.android.AndroidLinkSelection
import io.peerconnection.android.AndroidNearbyDevice
import io.peerconnection.android.AndroidNearbyBluetooth
import io.peerconnection.android.AndroidNearbyDiscovery
import io.peerconnection.android.AndroidNearbyEvent
import io.peerconnection.android.AndroidNearbyId
import io.peerconnection.android.AndroidNearbyPairing
import io.peerconnection.android.AndroidPeer
import io.peerconnection.android.AndroidPeerSdk
import io.peerconnection.android.AndroidSessionOptions
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import java.net.Inet4Address

internal sealed interface DiscoveryAction {
    data class Select(val id: AndroidNearbyId, val link: AndroidLinkSelection) : DiscoveryAction
    data class Sources(val options: AndroidDiscoveryOptions) : DiscoveryAction
    data object Refresh : DiscoveryAction
}

internal class DiscoveryWorkflow(
    private val aliases: DeviceAliases,
    private val paired: List<PairedRow>,
    private val actions: Channel<DiscoveryAction>,
    private val publish: (DemoScreen.Discovery) -> Unit,
) {
    suspend fun connect(
        sdk: AndroidPeerSdk,
        options: AndroidDiscoveryOptions,
        availableSources: AndroidDiscoveryOptions,
        session: AndroidSessionOptions,
        lanSource: Inet4Address?,
        pairing: AndroidNearbyPairing,
        bluetooth: AndroidNearbyBluetooth?,
        onSelected: (String, Boolean, AndroidLinkSelection) -> Unit,
    ): AndroidPeer {
        var sources = options
        while (true) {
            currentCoroutineContext().ensureActive()
            val discovery = sdk.startNearbyDiscovery(session, sources, lanSource, pairing, bluetooth = bluetooth)
            try {
                val (nextSources, selected) = scan(discovery, sources, availableSources, session.bluetoothOnly)
                sources = nextSources
                if (selected != null) {
                    val (device, link) = selected
                    onSelected(label(device), device.possiblePeerId != null, link)
                    return discovery.connect(device, link)
                }
            } finally {
                discovery.shutdown()
            }
            delay(700)
        }
    }

    private suspend fun scan(
        discovery: AndroidNearbyDiscovery,
        initial: AndroidDiscoveryOptions,
        available: AndroidDiscoveryOptions,
        bluetoothOnly: Boolean,
    ): Pair<AndroidDiscoveryOptions, Pair<AndroidNearbyDevice, AndroidLinkSelection>?> {
        var sources = initial
        val devices = LinkedHashMap<AndroidNearbyId, AndroidNearbyDevice>()
        val merged = HashMap<AndroidNearbyId, AndroidNearbyId>()
        val until = SystemClock.elapsedRealtime() + 110_000L
        var notice: String? = null
        publish(DemoScreen.Discovery(paired = paired, running = true, sources = sources,
            availableSources = available, bluetoothOnly = bluetoothOnly))
        while (true) {
            currentCoroutineContext().ensureActive()
            when (val event = discovery.nextEvent(200)) {
                is AndroidNearbyEvent.Upsert -> devices[event.device.id] = event.device
                is AndroidNearbyEvent.Removed -> devices.remove(event.id)
                is AndroidNearbyEvent.Merged -> {
                    devices.remove(event.from)
                    merged[event.from] = event.into
                }
                null -> Unit
            }
            val rows = devices.values.map { device ->
                NearbyRow(device.id, label(device), device.possiblePeerId?.toHex(), device.incoming, choices(device))
            }
            val unavailable = discovery.sourceStatuses().filterNot { it.available }.map {
                when (it.source) {
                    AndroidDiscoverySource.BLE -> "低功耗蓝牙"
                    AndroidDiscoverySource.UDP -> "局域网"
                    AndroidDiscoverySource.CLASSIC -> "经典蓝牙查询"
                }
            }
            val status = notice ?: unavailable.takeIf { it.isNotEmpty() }?.joinToString("、", postfix = "暂不可用")
            publish(DemoScreen.Discovery(paired = paired, rows = rows, running = true, notice = status,
                sources = sources, availableSources = available, bluetoothOnly = bluetoothOnly))
            when (val action = actions.tryReceive().getOrNull()) {
                null -> Unit
                DiscoveryAction.Refresh -> return sources to null
                is DiscoveryAction.Sources -> {
                    try {
                        discovery.setSources(action.options)
                        sources = action.options
                        notice = null
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        notice = "无法切换发现来源"
                    }
                }
                is DiscoveryAction.Select -> {
                    var id = action.id
                    repeat(merged.size) {
                        val next = merged[id]
                        if (next != null) id = next
                    }
                    val device = devices[id]
                    if (device != null && choices(device).any {
                        it.medium == action.link.medium && (action.link.protocol == null || it.protocol == action.link.protocol)
                    }) return sources to (device to action.link)
                    notice = "该信道已不可用，请重新选择"
                }
            }
            if (SystemClock.elapsedRealtime() >= until) return sources to null
        }
    }

    private fun label(device: AndroidNearbyDevice): String {
        val possible = device.possiblePeerId
        return possible?.let { aliases.alias(it) ?: device.displayName ?: "设备 ${it.toHex().take(8).uppercase()}" }
            ?: device.displayName
            ?: "设备 ${device.id.row.toString(16).uppercase()}"
    }

    private fun choices(device: AndroidNearbyDevice): List<AndroidLinkSelection> =
        if (device.incoming) device.incomingLinks else device.links
}
