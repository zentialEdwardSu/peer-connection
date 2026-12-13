package com.betterhv.peer.android

import java.net.Inet4Address
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

sealed interface AndroidHandoffAuthentication {
  /** Return six ASCII digits in an owned array that the SDK can clear. A null response declines pairing. */
  class Pair(val invitation: suspend () -> ByteArray?) : AndroidHandoffAuthentication

  /** Resume only with this explicitly selected local pin. */
  class Resume(peerId: ByteArray) : AndroidHandoffAuthentication {
    internal val expected = peerId.copyOf().also { require(it.size == 32) { "Expected a 32-byte peer ID" } }
  }

  /** Accept inbound resumption, and optionally display this attempt's one-time code to allow a first pair. */
  class Incoming(val displayInvitation: (suspend (ByteArray) -> Boolean)? = null) : AndroidHandoffAuthentication
}

class AndroidHandoffRequest(
  val selection: AndroidSelectedBle,
  val authentication: AndroidHandoffAuthentication,
  val lanSource: Inet4Address? = null,
  val listenPort: Int? = null,
  val timeoutMillis: Long = 120_000,
) {
  init {
    require(timeoutMillis in 1..120_000) { "Handoff timeout must be 1–120000 ms" }
    require(lanSource == null || selection.hint.network == AndroidHandoffNetwork.LAN) { "P2P does not use a LAN address" }
    require(listenPort == null || selection.role == AndroidBleRole.PERIPHERAL && listenPort in 0..65535) {
      "Only a peripheral may choose a listener port"
    }
    require(when (authentication) {
      is AndroidHandoffAuthentication.Pair -> selection.role == AndroidBleRole.CENTRAL
      is AndroidHandoffAuthentication.Incoming -> selection.role == AndroidBleRole.PERIPHERAL
      is AndroidHandoffAuthentication.Resume -> true
    }) { "Authentication does not match the selected BLE role" }
  }
}

enum class AndroidHandoffStage { ADVERTISING_READY, BLE_STOPPED, WIRELESS_READY, SESSION_READY }
enum class AndroidHandoffCarrier { TCP, QUIC }

class AndroidHandoffInfo internal constructor(native: NativeHandoffResult, val discoveryNonce: UInt) {
  val peerId: ByteArray = native.peerId
  val role: AndroidBleRole = if (native.peripheral) AndroidBleRole.PERIPHERAL else AndroidBleRole.CENTRAL
  val network: AndroidHandoffNetwork = if (native.p2p) AndroidHandoffNetwork.P2P else AndroidHandoffNetwork.LAN
  val carrier: AndroidHandoffCarrier = AndroidHandoffCarrier.entries[native.carrier]
  val frequencyMhz: Int? = native.frequencyMhz.takeIf { it > 0 }
}

/**
 * Owns the authenticated data plane, route watch, and handoff cleanup.
 * Use [shutdown] before closing the parent SDK, or call [AndroidPeerSdk.shutdown].
 */
class AndroidHandoffSession internal constructor(
  native: NativeHandoffResult,
  discoveryNonce: UInt,
  private val cleanup: suspend () -> Unit,
) : AutoCloseable {
  val peer = AndroidPeer(native.peer)
  val info = AndroidHandoffInfo(native, discoveryNonce)
  private val closing = AtomicBoolean()
  private val completion = CompletableDeferred<Result<Unit>>()

  /** Ends data transfer and waits for the runtime and Wi-Fi lease to finish closing. */
  suspend fun shutdown() {
    close()
    completion.await().getOrThrow()
  }

  /** Starts cleanup in the background. Use [shutdown] to await its result. */
  override fun close() {
    if (closing.compareAndSet(false, true)) CoroutineScope(Dispatchers.IO).launch {
      completion.complete(runCatching { cleanup() })
    }
  }
}

internal class NativeHandoffResult(
  val handle: Long,
  val peer: Long,
  val peerId: ByteArray,
  val peripheral: Boolean,
  val p2p: Boolean,
  val carrier: Int,
  val frequencyMhz: Int,
)
