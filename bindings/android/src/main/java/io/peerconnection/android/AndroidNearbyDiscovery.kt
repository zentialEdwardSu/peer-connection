package io.peerconnection.android

import android.content.Context
import android.net.ConnectivityManager
import java.net.Inet4Address
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** Discovery sources are independent of the first business link. */
data class AndroidDiscoveryOptions(
  val ble: Boolean = true,
  val udp: Boolean = true,
  val classic: Boolean = false,
)

/** One-time, private pairing prompts. Both callbacks run on the main thread. */
class AndroidNearbyPairing(
  /** Return six ASCII digits in an owned array, or null to decline. The SDK clears the array. */
  val enterInvitation: suspend () -> ByteArray?,
  /** Show the issued code for the current request and confirm pairing. The SDK clears the array. */
  val showInvitation: suspend (ByteArray) -> Boolean,
)

/** A peer's Classic endpoint obtained from trusted configuration. */
class AndroidRfcommEndpoint(address: String, val service: UUID) {
  internal val address = classicAddress(address)

  init { require(service != UUID(0, 0)) { "RFCOMM service must be nonzero" } }
}

/** Selects the pairing policy of an authenticated SDK session using Classic Bluetooth. */
enum class AndroidBluetoothPairingMode(val defaultService: UUID) {
  SYSTEM(UUID.fromString("88b1e85f-4636-4d45-8bf1-148827e9440e")),
  APPLICATION(UUID.fromString("c3a52106-0991-40d1-9e4c-0c049e7c7d35")),
}

/** Overrides the nearby session's RFCOMM settings. A local address must be the host's Classic hardware address. */
class AndroidNearbyBluetooth private constructor(
  val service: UUID,
  localAddress: String?,
  private val remote: AndroidRfcommEndpoint?,
  val pairingMode: AndroidBluetoothPairingMode,
) {
  constructor(service: UUID, localAddress: String? = null, remote: AndroidRfcommEndpoint? = null) :
    this(service, localAddress, remote, AndroidBluetoothPairingMode.SYSTEM)

  constructor(pairingMode: AndroidBluetoothPairingMode, localAddress: String? = null, remote: AndroidRfcommEndpoint? = null) :
    this(pairingMode.defaultService, localAddress, remote, pairingMode)

  private val local = localAddress?.let(::classicAddress)

  init {
    require(service != UUID(0, 0)) { "RFCOMM service must be nonzero" }
    val application = pairingMode == AndroidBluetoothPairingMode.APPLICATION
    require((service == AndroidBluetoothPairingMode.APPLICATION.defaultService) == application) {
      "RFCOMM service must match the selected pairing mode"
    }
    require(remote == null || remote.service == service) {
      "Remote RFCOMM service must match the configured service"
    }
  }

  internal fun encode(): ByteArray {
    val mask = (if (local != null) 1 else 0) or (if (remote != null) 2 else 0) or
      (if (pairingMode == AndroidBluetoothPairingMode.APPLICATION) 4 else 0)
    val config = ByteBuffer.allocate(17 + (local?.size ?: 0) + if (remote != null) 22 else 0)
    config.put(mask.toByte())
    config.putLong(service.mostSignificantBits).putLong(service.leastSignificantBits)
    local?.let(config::put)
    remote?.let {
      config.put(it.address)
      config.putLong(it.service.mostSignificantBits).putLong(it.service.leastSignificantBits)
    }
    return config.array()
  }
}

internal fun classicAddress(address: String): ByteArray {
  val parts = address.split(':')
  require(parts.size == 6 && parts.all { it.length == 2 && it.all { digit -> digit.digitToIntOrNull(16) != null } }) {
    "Expected a six-octet Bluetooth Classic address"
  }
  return parts.map { it.toInt(16).toByte() }.toByteArray()
}

data class AndroidNearbyId(val round: Long, val row: Long)

/** Unauthenticated Classic Bluetooth evidence associated with this discovery row. */
enum class AndroidNearbyBluetoothStatus {
  NOT_OFFERED,
  NO_LOCAL_PROVIDER,
  NEEDS_BOOTSTRAP,
  SERVICE_DISCOVERED,
}

class AndroidNearbyDevice internal constructor(
  internal val owner: Any,
  val id: AndroidNearbyId,
  possiblePeerId: ByteArray?,
  val rssi: Int?,
  val incoming: Boolean,
  val hasLan: Boolean,
  val hasBle: Boolean,
  /** Application-advertised UTF-8 name. It is unverified and may be absent or shortened over BLE. */
  val displayName: String? = null,
  val hasClassic: Boolean = false,
  val links: List<AndroidLinkSelection> = emptyList(),
  /** Four-hex-digit BLE display hint. The SDK authenticates the peer separately. */
  val shortCode: Int? = null,
  /** The alternatives requested by a live inbound connection, if any. */
  val incomingLinks: List<AndroidLinkSelection> = emptyList(),
  val bluetoothStatus: AndroidNearbyBluetoothStatus = AndroidNearbyBluetoothStatus.NOT_OFFERED,
  private val classicAddressBytes: ByteArray? = null,
) {
  private val hint = possiblePeerId?.copyOf()

  /** A display hint. The connection authenticates the selected peer separately. */
  val possiblePeerId: ByteArray? get() = hint?.copyOf()

  /** Compares the SDP address with a caller-supplied Classic address. The address is not an identity proof. */
  fun matchesClassicAddress(address: String): Boolean = classicAddressBytes?.contentEquals(classicAddress(address)) == true
}

sealed interface AndroidNearbyEvent {
  data class Upsert(val device: AndroidNearbyDevice) : AndroidNearbyEvent
  data class Removed(val id: AndroidNearbyId) : AndroidNearbyEvent
  data class Merged(val from: AndroidNearbyId, val into: AndroidNearbyId) : AndroidNearbyEvent
}

enum class AndroidDiscoverySource { BLE, UDP, CLASSIC }

data class AndroidDiscoverySourceStatus(
  val source: AndroidDiscoverySource,
  val available: Boolean,
  val detail: String,
)

/** An owned discovery round. Closing it stops the enabled sources. */
class AndroidNearbyDiscovery internal constructor(handle: Long) : AndroidHandle(handle) {
  private val owner = Any()

  /** Collect upserts, merges and removals until cancellation or picker shutdown. */
  fun events(): kotlinx.coroutines.flow.Flow<AndroidNearbyEvent> = kotlinx.coroutines.flow.flow {
    while (true) { nextEvent()?.let { emit(it) } }
  }

  suspend fun nextEvent(timeoutMillis: Long = 1_000): AndroidNearbyEvent? = operationIo { handle, operation ->
    val event = NativeBridge.pollNearby(handle, timeoutMillis, operation) ?: return@operationIo null
    val id = AndroidNearbyId(event.round, event.row)
    when (event.kind) {
      0 -> AndroidNearbyEvent.Upsert(AndroidNearbyDevice(owner, id, event.possiblePeerId,
        event.rssi.takeUnless { it == Int.MIN_VALUE }, event.incoming, event.lan, event.ble,
        event.displayName?.decodeToString(), event.classic, event.links.map(AndroidLinkSelection::decode),
        event.shortCode.takeUnless { it < 0 }, event.incomingLinks.map(AndroidLinkSelection::decode),
        AndroidNearbyBluetoothStatus.entries[event.bluetoothStatus], event.classicAddress))
      1 -> AndroidNearbyEvent.Removed(id)
      2 -> AndroidNearbyEvent.Merged(id, AndroidNearbyId(event.targetRound, event.targetRow))
      else -> error("Unknown nearby discovery event")
    }
  }

  /** Changes source subscriptions while retaining the discovery round and unaffected devices. */
  suspend fun setSources(options: AndroidDiscoveryOptions) = operationIo { handle, operation ->
    NativeBridge.setNearbySources(handle, options.ble, options.udp, options.classic, operation)
  }

  /** Read readiness or a failure reason for each source that has reported its state. */
  suspend fun sourceStatuses(): List<AndroidDiscoverySourceStatus> = io { handle ->
    NativeBridge.nearbySourceStatuses(handle).mapNotNull {
      val source = when (it.source) {
        "ble" -> AndroidDiscoverySource.BLE
        "lan" -> AndroidDiscoverySource.UDP
        "classic" -> AndroidDiscoverySource.CLASSIC
        else -> return@mapNotNull null
      }
      AndroidDiscoverySourceStatus(source, it.available, it.detail)
    }
  }

  /** Stops the picker and waits until it has released its discovery radio. */
  suspend fun shutdown() = withContext(NonCancellable + Dispatchers.IO) {
    consumeIfOpen(NativeBridge::shutdownNearby)
  }

  /** Tries the explicitly selected link once. The SDK never changes media after a first-link failure. */
  suspend fun connect(device: AndroidNearbyDevice, link: AndroidLinkSelection): AndroidPeer {
    require(device.owner === owner) { "Device belongs to another discovery round" }
    return try {
      ownedOperationIo { handle, operation ->
        AndroidPeer(NativeBridge.connectNearbyVia(handle, device.id.round, device.id.row, link.encode(), operation))
      }
    } finally {
      shutdown()
    }
  }

  /** Reconnects an SDP-only device against a peer identity already trusted by this SDK. */
  suspend fun reconnectClassic(device: AndroidNearbyDevice, peerId: ByteArray): AndroidPeer {
    require(device.owner === owner && device.hasClassic) { "Select a Classic device from this discovery round" }
    require(peerId.size == 32) { "Expected a 32-byte peer identity" }
    val identity = peerId.copyOf()
    return try {
      ownedOperationIo { handle, operation ->
        AndroidPeer(NativeBridge.connectClassicPinned(handle, device.id.round, device.id.row, identity, operation))
      }
    } finally {
      shutdown()
    }
  }

  /** Uses the selected row's current endpoints and consumes this round. */
  suspend fun connect(device: AndroidNearbyDevice): AndroidPeer {
    require(device.owner === owner) { "Device belongs to another discovery round" }
    return try {
      ownedOperationIo { handle, operation ->
        AndroidPeer(NativeBridge.connectNearby(handle, device.id.round, device.id.row, operation))
      }
    } finally {
      shutdown()
    }
  }
}

/** A secure RFCOMM listener explicitly created by the application. */
class AndroidClassicHost internal constructor(handle: Long) : AndroidHandle(handle) {
  /** Returns six ASCII digits to share privately. The caller clears this array after use. */
  suspend fun openInvitation(): ByteArray = io(NativeBridge::classicInvitation)

  /** Accepts one authorized connection. Cancelling accept closes this listener. */
  suspend fun accept(): AndroidPeer = try {
    ownedOperationIo { handle, operation -> AndroidPeer(NativeBridge.acceptClassic(handle, operation)) }
  } finally {
    close()
  }
}

internal class NativeNearbyEvent(
  val kind: Int,
  val round: Long,
  val row: Long,
  val targetRound: Long,
  val targetRow: Long,
  val possiblePeerId: ByteArray?,
  val rssi: Int,
  val incoming: Boolean,
  val lan: Boolean,
  val ble: Boolean,
  val displayName: ByteArray?,
  val classic: Boolean,
  val links: IntArray,
  val shortCode: Int,
  val incomingLinks: IntArray,
  val bluetoothStatus: Int,
  val classicAddress: ByteArray?,
) {
  constructor(kind: Int, round: Long, row: Long, targetRound: Long, targetRow: Long,
    possiblePeerId: ByteArray?, rssi: Int, incoming: Boolean, lan: Boolean, ble: Boolean,
    displayName: ByteArray?) : this(kind, round, row, targetRound, targetRow, possiblePeerId,
    rssi, incoming, lan, ble, displayName, false, intArrayOf(), -1, intArrayOf(), 0, null)
}

internal class NativeDiscoverySourceStatus(val source: String, val available: Boolean, val detail: String)

internal class NativeNearbyPairing(private val pairing: AndroidNearbyPairing) : AutoCloseable {
  private val lifetime = SupervisorJob()

  fun exchange(code: ByteArray?, timeoutMillis: Long): ByteArray? = try {
    runBlocking(lifetime) {
      withTimeoutOrNull(timeoutMillis) {
        withContext(Dispatchers.Main.immediate) {
          if (code == null) {
            pairing.enterInvitation()?.also { response ->
              if (response.size != 6 || response.any { it !in 48..57 }) {
                response.fill(0)
                throw IllegalArgumentException("The invitation must contain six ASCII digits")
              }
            }
          } else if (pairing.showInvitation(code)) byteArrayOf() else null
        }
      }
    }
  } catch (_: CancellationException) {
    null
  } finally {
    code?.fill(0)
  }

  override fun close() { lifetime.cancel() }
}

internal class NativeNearbyLan private constructor(manager: ConnectivityManager, val route: WifiLan) : AutoCloseable {
  private val closed = AtomicBoolean()
  private val lost = AtomicBoolean()
  private val token = java.util.concurrent.atomic.AtomicLong()
  private val subscription = route.watch(manager) {
    lost.set(true)
    token.get().takeIf { it != 0L }?.let(NativeBridge::nearbyLanLost)
  }

  fun source(): ByteArray = route.source.address
  fun prefix(): Int = route.prefix
  fun index(): Int = route.index
  fun network(): Long = route.network.networkHandle

  fun bind(id: Long): Boolean {
    token.set(id)
    return !lost.get() && !closed.get()
  }

  override fun close() {
    if (closed.compareAndSet(false, true)) subscription.close()
  }

  companion object {
    fun open(context: Context, source: Inet4Address?): NativeNearbyLan? {
      val manager = context.getSystemService(ConnectivityManager::class.java) ?: return null
      return try {
        NativeNearbyLan(manager, selectWifiLan(manager, source))
      } catch (_: IllegalStateException) {
        null
      } catch (_: SecurityException) {
        null
      }
    }
  }
}
