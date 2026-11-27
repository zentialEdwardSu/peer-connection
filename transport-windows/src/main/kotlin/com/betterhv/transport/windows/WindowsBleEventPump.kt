package com.betterhv.transport.windows

import com.betterhv.transport.core.session.BleControlLinks
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

class WindowsBleEventPump(
  private val native: WindowsNativeApi,
  private val onError: (Exception) -> Unit = {},
) {
  suspend fun run(onEvent: suspend (BleControlEvent) -> Unit) = withContext(Dispatchers.IO) {
    while (isActive) {
      val event = try {
        native.pollBleEvent(500)
      } catch (error: CancellationException) {
        throw error
      } catch (error: Exception) {
        onError(error)
        delay(250)
        null
      }
      if (event != null) onEvent(event)
    }
  }

  suspend fun serve(links: BleControlLinks): Unit = links.use {
    run { event ->
      when (event) {
        is BleControlEvent.Record -> links.onRecord(event.client, event.bytes)
        is BleControlEvent.Mtu -> links.onMtu(event.client, event.mtu)
        is BleControlEvent.Disconnected -> links.onDisconnected(event.client)
        is BleControlEvent.Connected -> Unit
      }
    }
  }
}

fun WindowsNativeApi.controlLinks(accept: (com.betterhv.transport.core.session.RecordLink) -> Unit): BleControlLinks =
  BleControlLinks({ peer, bytes -> notifyBle(peer, bytes) }, accept)
