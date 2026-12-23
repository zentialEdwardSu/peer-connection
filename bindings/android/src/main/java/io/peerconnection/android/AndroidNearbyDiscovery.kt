package io.peerconnection.android

import android.content.Context
import android.net.ConnectivityManager
import java.net.Inet4Address
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** Both discovery sources run by default. */
data class AndroidDiscoveryOptions(val ble: Boolean = true, val udp: Boolean = true) {
  init { require(ble || udp) { "Enable BLE, UDP, or both" } }
}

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
}

/** Overrides the nearby session's RFCOMM settings. A local address must be the host's Classic hardware address. */
class AndroidNearbyBluetooth(
  val service: UUID,
  localAddress: String? = null,
  private val remote: AndroidRfcommEndpoint? = null,
) {
  private val local = localAddress?.let(::classicAddress)

  internal fun encode(): ByteArray {
    val mask = (if (local != null) 1 else 0) or (if (remote != null) 2 else 0)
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

private fun classicAddress(address: String): ByteArray {
  val parts = address.split(':')
  require(parts.size == 6 && parts.all { it.length == 2 && it.all { digit -> digit.digitToIntOrNull(16) != null } }) {
    "Expected a six-octet Bluetooth Classic address"
  }
  return parts.map { it.toInt(16).toByte() }.toByteArray()
}

data class AndroidNearbyId(val round: Long, val row: Long)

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
) {
  private val hint = possiblePeerId?.copyOf()

  /** A display hint. The connection authenticates the selected peer separately. */
  val possiblePeerId: ByteArray? get() = hint?.copyOf()
}

sealed interface AndroidNearbyEvent {
  data class Upsert(val device: AndroidNearbyDevice) : AndroidNearbyEvent
  data class Removed(val id: AndroidNearbyId) : AndroidNearbyEvent
  data class Merged(val from: AndroidNearbyId, val into: AndroidNearbyId) : AndroidNearbyEvent
}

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
        event.displayName?.decodeToString()))
      1 -> AndroidNearbyEvent.Removed(id)
      2 -> AndroidNearbyEvent.Merged(id, AndroidNearbyId(event.targetRound, event.targetRow))
      else -> error("Unknown nearby discovery event")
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
      close()
    }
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
)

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
