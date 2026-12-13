package com.betterhv.peer.android

/** Network to use after a selected BLE handoff. */
enum class AndroidHandoffNetwork { LAN, P2P }

/** A locally pinned identity and whether the SDK can attempt BLE resumption with it. */
class AndroidPairedPeer internal constructor(val peerId: ByteArray, val canResume: Boolean)

/** An unverified D1 advertisement. Use an authenticated handoff to establish identity. */
class AndroidDiscoveryHint internal constructor(internal val bytes: ByteArray) {
  private val flags = bytes[1].toInt()
  val android: Boolean get() = flags and 1 != 0
  val network: AndroidHandoffNetwork get() = if (flags and 2 == 0) AndroidHandoffNetwork.LAN else AndroidHandoffNetwork.P2P
  val canPair: Boolean get() = flags and 4 != 0
  val canResume: Boolean get() = flags and 8 != 0
  val canBePeripheral: Boolean get() = flags and 16 != 0
  val hasMorePages: Boolean get() = flags and 64 != 0
  val nonce: UInt get() = (2..5).fold(0u) { value, index -> (value shl 8) or (bytes[index].toUInt() and 255u) }
  val directedTarget: Int? get() = if (flags and 32 == 0) null else
    ((bytes[6].toInt() and 255) shl 8) or (bytes[7].toInt() and 255)
}

class AndroidDiscoveryCandidate internal constructor(
  internal val owner: Any,
  val id: AndroidBleCandidateId,
  val hint: AndroidDiscoveryHint,
  val rssi: Int?,
  val possiblePeerIds: List<ByteArray>,
)

class AndroidIncomingBleLink internal constructor(internal val owner: Any, val id: AndroidBleLinkId, val mtu: Int)

sealed interface AndroidDiscoveryEvent {
  data class Started(val role: AndroidBleRole) : AndroidDiscoveryEvent
  data class Candidate(val candidate: AndroidDiscoveryCandidate) : AndroidDiscoveryEvent
  data class Incoming(val link: AndroidIncomingBleLink) : AndroidDiscoveryEvent
  data class Failed(val generation: AndroidBleGeneration, val reason: AndroidBleFailure) : AndroidDiscoveryEvent
}

/** Owns independent scan and advertising activities and their event pump. */
class AndroidDiscoverySession internal constructor(
  native: NativeDiscoveryStart,
  val network: AndroidHandoffNetwork,
) : AndroidHandle(native.handle) {
  private val owner = Any()
  @Volatile var advertisedHint: AndroidDiscoveryHint? = native.hint?.let(::AndroidDiscoveryHint)
    private set

  /** Candidate events with the same ID replace the previous observation. Select or close after an incoming event. */
  suspend fun nextEvent(timeoutMillis: Long = 1_000): AndroidDiscoveryEvent? = io {
    val event = NativeBridge.pollDiscovery(it, timeoutMillis) ?: return@io null
    when (event.kind) {
      0 -> AndroidDiscoveryEvent.Started(AndroidBleRole.CENTRAL)
      1 -> AndroidDiscoveryEvent.Started(AndroidBleRole.PERIPHERAL)
      2 -> AndroidDiscoveryEvent.Candidate(AndroidDiscoveryCandidate(owner, AndroidBleCandidateId(event.token),
        AndroidDiscoveryHint(checkNotNull(event.hint)), event.value.takeUnless { rssi -> rssi == Int.MIN_VALUE },
        event.matches.asList()))
      3 -> AndroidDiscoveryEvent.Incoming(AndroidIncomingBleLink(owner, AndroidBleLinkId(event.token), event.value))
      4 -> AndroidDiscoveryEvent.Failed(AndroidBleGeneration(event.token), AndroidBleFailure.entries[event.value])
      else -> error("Unknown Android discovery event")
    }
  }

  /** Replaces just the advertising generation after its confirmed stop. */
  suspend fun updateAdvertising(
    page: Int = 0,
    targetNonce: UShort? = null,
    targetPeerId: ByteArray? = null,
    rotateNonce: Boolean = false,
  ): AndroidDiscoveryHint = io {
    AndroidDiscoveryHint(NativeBridge.updateDiscovery(it, rotateNonce, page, targetNonce?.toInt() ?: -1, targetPeerId))
      .also { hint -> advertisedHint = hint }
  }

  /** Consumes discovery and connects to this candidate's exact observed service. */
  suspend fun select(candidate: AndroidDiscoveryCandidate): AndroidSelectedBle {
    require(candidate.owner === owner) { "Candidate belongs to another discovery session" }
    return ownedIo { consumeNow {
      AndroidSelectedBle(NativeBridge.selectDiscovery(it, false, candidate.id.value, candidate.hint.bytes))
    } }
  }

  /** Consumes discovery and retains this incoming subscription. */
  suspend fun accept(link: AndroidIncomingBleLink): AndroidSelectedBle {
    require(link.owner === owner) { "Link belongs to another discovery session" }
    return ownedIo { consumeNow { AndroidSelectedBle(NativeBridge.selectDiscovery(it, true, link.id.value, null)) } }
  }

  /** Stops both activities and waits for the platform's stop confirmations. */
  suspend fun shutdown() = consume(NativeBridge::shutdownDiscovery)
}

class AndroidSelectedBle internal constructor(native: NativeDiscoverySelection) : AndroidHandle(native.handle) {
  val role = if (native.peripheral) AndroidBleRole.PERIPHERAL else AndroidBleRole.CENTRAL
  val hint = AndroidDiscoveryHint(native.hint)

  internal fun schedule(sdk: Long, timeout: Long): Long = consumeNow { NativeBridge.scheduleHandoff(sdk, it, timeout) }
}

internal class NativeDiscoveryStart(val handle: Long, val hint: ByteArray?)
internal class NativeDiscoverySelection(val handle: Long, val peripheral: Boolean, val hint: ByteArray)
internal class NativeDiscoveryEvent(val kind: Int, val token: Long, val hint: ByteArray?, val value: Int, val matches: Array<ByteArray>)
