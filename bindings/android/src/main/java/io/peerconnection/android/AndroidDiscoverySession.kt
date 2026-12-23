package io.peerconnection.android

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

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

/** A user-selectable discovery event. Connect only after the user chooses this target. */
sealed interface AndroidDiscoveryTarget {
  val role: AndroidBleRole
}

enum class AndroidDiscoveryAuthentication { UNAVAILABLE, WAITING, PAIR, RESUME }

class AndroidDiscoveryCandidate internal constructor(
  internal val owner: Any,
  val id: AndroidBleCandidateId,
  val hint: AndroidDiscoveryHint,
  val rssi: Int?,
  val possiblePeerIds: List<ByteArray>,
  val authentication: AndroidDiscoveryAuthentication,
) : AndroidDiscoveryTarget {
  override val role: AndroidBleRole get() = AndroidBleRole.CENTRAL

  internal val expectedPeer = possiblePeerIds.firstOrNull()
    ?.takeIf { authentication == AndroidDiscoveryAuthentication.RESUME }?.copyOf()

  /** Possible local pin for display. The session verifies the actual peer. */
  val possiblePeerId: ByteArray? get() = expectedPeer?.copyOf()

  val isDirectedInvitation: Boolean get() = hint.directedTarget != null
}

class AndroidIncomingBleLink internal constructor(internal val owner: Any, val id: AndroidBleLinkId, val mtu: Int) :
  AndroidDiscoveryTarget {
  override val role: AndroidBleRole get() = AndroidBleRole.PERIPHERAL
}

sealed interface AndroidDiscoveryEvent {
  data class Started(val role: AndroidBleRole) : AndroidDiscoveryEvent
  data class Candidate(val candidate: AndroidDiscoveryCandidate) : AndroidDiscoveryEvent
  data class Incoming(val link: AndroidIncomingBleLink) : AndroidDiscoveryEvent
  data class Failed(val generation: AndroidBleGeneration, val reason: AndroidBleFailure) : AndroidDiscoveryEvent
}

/** Owns independent scan and advertising activities. Drive the picker from one coroutine. */
class AndroidDiscoverySession internal constructor(
  native: NativeDiscoveryStart,
  val network: AndroidHandoffNetwork,
  private val sdk: AndroidPeerSdk,
  private val pair: Boolean,
) : AndroidHandle(native.handle) {
  private val owner = Any()
  private var invitedPeer: ByteArray? = null
  @Volatile var advertisedHint: AndroidDiscoveryHint? = native.hint?.let(::AndroidDiscoveryHint)
    private set
  val hasDirectedInvitation: Boolean get() = advertisedHint?.directedTarget != null

  /** Candidate events with the same ID replace the previous observation. Select or close after an incoming event. */
  suspend fun nextEvent(timeoutMillis: Long = 1_000): AndroidDiscoveryEvent? = operationIo { handle, operation ->
    val event = NativeBridge.pollDiscoveryOperation(handle, timeoutMillis, operation) ?: return@operationIo null
    when (event.kind) {
      0 -> AndroidDiscoveryEvent.Started(AndroidBleRole.CENTRAL)
      1 -> AndroidDiscoveryEvent.Started(AndroidBleRole.PERIPHERAL)
      2 -> AndroidDiscoveryEvent.Candidate(AndroidDiscoveryCandidate(owner, AndroidBleCandidateId(event.token),
        AndroidDiscoveryHint(checkNotNull(event.hint)), event.value.takeUnless { rssi -> rssi == Int.MIN_VALUE },
        event.matches.asList(), AndroidDiscoveryAuthentication.entries[event.authentication]))
      3 -> AndroidDiscoveryEvent.Incoming(AndroidIncomingBleLink(owner, AndroidBleLinkId(event.token), event.value))
      4 -> AndroidDiscoveryEvent.Failed(AndroidBleGeneration(event.token), AndroidBleFailure.entries[event.value])
      else -> error("Unknown Android discovery event")
    }
  }

  /** Collect from one coroutine. An incoming offer transfers control to the picker UI. */
  fun events(): kotlinx.coroutines.flow.Flow<AndroidDiscoveryEvent> = kotlinx.coroutines.flow.flow {
    while (true) {
      val event = nextEvent(30_000) ?: continue
      emit(event)
      if (event is AndroidDiscoveryEvent.Incoming || event is AndroidDiscoveryEvent.Failed) break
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
      .also { hint ->
        advertisedHint = hint
        invitedPeer = targetPeerId?.copyOf()
      }
  }

  /** Advances advertising pages, refreshes the marker, and expires a directed invitation. */
  suspend fun maintainAdvertising(): Unit = io {
    NativeBridge.maintainDiscovery(it)?.let { bytes ->
      advertisedHint = AndroidDiscoveryHint(bytes)
      invitedPeer = null
    }
  }

  /** Replaces the local marker and ends any directed invitation. */
  suspend fun refreshAdvertising() {
    updateAdvertising(rotateNonce = true)
  }

  /** Whether this candidate belongs in this picker, including invitations addressed to its marker. */
  fun isVisible(candidate: AndroidDiscoveryCandidate): Boolean {
    val own = advertisedHint
    val hint = candidate.hint
    return candidate.owner === owner && hint.network == network && hint.nonce != own?.nonce &&
      (hint.directedTarget == null || hint.directedTarget == own?.nonce?.toUShort()?.toInt())
  }

  /** Whether the current observation supports connecting on LAN or sending a Wi-Fi Direct invitation. */
  fun canSelect(candidate: AndroidDiscoveryCandidate): Boolean = isVisible(candidate) &&
    (candidate.authentication == AndroidDiscoveryAuthentication.PAIR || candidate.authentication == AndroidDiscoveryAuthentication.RESUME) &&
    when (network) {
      AndroidHandoffNetwork.LAN -> candidate.hint.canBePeripheral
      AndroidHandoffNetwork.P2P -> if (candidate.hint.android) {
        sdk.canJoinGroup && candidate.hint.canBePeripheral
      } else advertisedHint?.canBePeripheral == true
    }

  /** Advertises a Wi-Fi Direct invitation. Connect after the incoming link is presented and accepted. */
  suspend fun invite(candidate: AndroidDiscoveryCandidate) {
    require(network == AndroidHandoffNetwork.P2P && !candidate.hint.android && canSelect(candidate)) { "Candidate cannot receive a Wi-Fi Direct invitation" }
    updateAdvertising(targetNonce = candidate.hint.nonce.toUShort(), targetPeerId = candidate.expectedPeer)
  }

  /** Possible local pin used for display before the selected target is authenticated. */
  fun possiblePeerId(target: AndroidDiscoveryTarget): ByteArray? = when (target) {
    is AndroidDiscoveryCandidate -> if (target.owner === owner) target.possiblePeerId else null
    is AndroidIncomingBleLink -> if (target.owner === owner) invitedPeer?.copyOf() else null
  }

  /**
   * Opens an authenticated session for a selected LAN candidate or accepted incoming link.
   * A possible pin is verified by the handoff. First pairing uses the supplied invitation UI.
   * Android group owners accept a direct selection on a verified group client. Use [invite] for Windows.
   */
  suspend fun connect(
    target: AndroidDiscoveryTarget,
    enterInvitation: (suspend () -> ByteArray?)? = null,
    displayInvitation: (suspend (ByteArray) -> Boolean)? = null,
    onStage: suspend (AndroidHandoffStage) -> Unit = {},
  ): AndroidHandoffSession {
    val authentication = when (target) {
      is AndroidDiscoveryCandidate -> {
        require((network == AndroidHandoffNetwork.LAN || target.hint.android) && canSelect(target)) { "Candidate cannot open an outgoing handoff" }
        target.expectedPeer?.let { AndroidHandoffAuthentication.Resume(it) }
          ?: AndroidHandoffAuthentication.Pair(requireNotNull(enterInvitation) { "First pairing requires an invitation handler" })
      }
      is AndroidIncomingBleLink -> invitedPeer?.let { AndroidHandoffAuthentication.Resume(it) }
        ?: AndroidHandoffAuthentication.Incoming(displayInvitation.takeIf { pair })
    }
    val selected = when (target) {
      is AndroidDiscoveryCandidate -> select(target)
      is AndroidIncomingBleLink -> accept(target)
    }
    return selected.use { sdk.establishHandoff(AndroidHandoffRequest(it, authentication), onStage) }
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

  /** Stops both activities and waits for the platform's stop confirmations if this picker is still open. */
  suspend fun shutdown(): Unit = withContext(Dispatchers.IO) { consumeIfOpen(NativeBridge::shutdownDiscovery) }
}

class AndroidSelectedBle internal constructor(native: NativeDiscoverySelection) : AndroidHandle(native.handle) {
  val role = if (native.peripheral) AndroidBleRole.PERIPHERAL else AndroidBleRole.CENTRAL
  val hint = AndroidDiscoveryHint(native.hint)

  internal fun schedule(sdk: Long, timeout: Long): Long = consumeNow { NativeBridge.scheduleHandoff(sdk, it, timeout) }
}

internal class NativeDiscoveryStart(val handle: Long, val hint: ByteArray?)
internal class NativeDiscoverySelection(val handle: Long, val peripheral: Boolean, val hint: ByteArray)
internal class NativeDiscoveryEvent @JvmOverloads constructor(
  val kind: Int,
  val token: Long,
  val hint: ByteArray?,
  val value: Int,
  val matches: Array<ByteArray>,
  val authentication: Int = 0,
)
