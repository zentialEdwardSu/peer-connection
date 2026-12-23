package io.peerconnection.transferdemo

import android.os.SystemClock
import io.peerconnection.android.AndroidDiscoveryOptions
import io.peerconnection.android.AndroidNearbyDevice
import io.peerconnection.android.AndroidNearbyDiscovery
import io.peerconnection.android.AndroidNearbyEvent
import io.peerconnection.android.AndroidNearbyId
import io.peerconnection.android.AndroidNearbyPairing
import io.peerconnection.android.AndroidPeer
import io.peerconnection.android.AndroidPeerSdk
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import java.net.Inet4Address

internal sealed interface DiscoveryAction {
    data class Select(val id: AndroidNearbyId) : DiscoveryAction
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
        lanSource: Inet4Address?,
        pairing: AndroidNearbyPairing,
        onSelected: (String, Boolean) -> Unit,
    ): AndroidPeer {
        while (true) {
            currentCoroutineContext().ensureActive()
            val discovery = sdk.startNearbyDiscovery(options, lanSource, pairing)
            try {
                val selected = scan(discovery)
                if (selected != null) {
                    onSelected(label(selected), selected.possiblePeerId != null)
                    return discovery.connect(selected)
                }
            } finally {
                discovery.close()
            }
            delay(700)
        }
    }

    private suspend fun scan(discovery: AndroidNearbyDiscovery): AndroidNearbyDevice? {
        val devices = LinkedHashMap<AndroidNearbyId, AndroidNearbyDevice>()
        val merged = HashMap<AndroidNearbyId, AndroidNearbyId>()
        val until = SystemClock.elapsedRealtime() + 110_000L
        publish(DemoScreen.Discovery(paired = paired, running = true))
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
                NearbyRow(device.id, label(device), device.possiblePeerId?.toHex(), device.incoming)
            }
            publish(DemoScreen.Discovery(paired = paired, rows = rows, running = true))
            when (val action = actions.tryReceive().getOrNull()) {
                null -> Unit
                DiscoveryAction.Refresh -> return null
                is DiscoveryAction.Select -> {
                    var id = action.id
                    repeat(merged.size) {
                        val next = merged[id]
                        if (next != null) id = next
                    }
                    devices[id]?.let { return it }
                }
            }
            if (SystemClock.elapsedRealtime() >= until) return null
        }
    }

    private fun label(device: AndroidNearbyDevice): String {
        val possible = device.possiblePeerId
        return possible?.let { aliases.alias(it) ?: "设备 ${it.toHex().take(8).uppercase()}" }
            ?: "设备 ${device.id.row.toString(16).uppercase()}"
    }
}
