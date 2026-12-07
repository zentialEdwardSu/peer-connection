package com.betterhv.transport.core.spi

import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.session.RecordLink
import com.betterhv.transport.core.session.PhysicalBleLink
import com.betterhv.transport.core.session.TransportServer
import kotlinx.coroutines.flow.Flow
import java.net.Inet6Address
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID

/** A platform lease. A lost lease must replay one loss notification to late subscribers. */
interface WirelessBinding : AutoCloseable {
  val localAddress: InetAddress
  /** Index of this lease's interface. Required for an IPv6 link-local dial. */
  val interfaceIndex: Int get() = (localAddress as? Inet6Address)?.scopeId ?: 0
  /**
   * Thread-safe, non-blocking snapshot used to authorize opening a socket or listener.
   * Mark this lease lost atomically before publishing to [lost]. Once true, it must stay true.
   */
  val isLost: Boolean
  val ssid: ByteArray?
  val passphrase: ByteArray?
  /** Returns an unconnected socket already associated with the selected network. */
  fun newBoundSocket(): Socket
  /** Returns a listening socket already bound to [localAddress] and an assigned port. */
  fun newBoundListener(): ServerSocket
  val lost: Flow<Unit>
}

/** Identifies an attempt on this runtime. Call [authorizeSideEffect] immediately before changing the network. */
class WirelessAttempt internal constructor(
  val sessionId: Long,
  val peerDeviceId: String,
  val upgradeId: UUID,
  val generation: Long,
  val localDriver: Int,
  val wireMode: Int,
  val listen: Boolean,
  val initiator: Boolean,
  private val remaining: () -> Long,
  private val authorize: () -> Unit,
) {
  val remainingMillis: Long get() = remaining()

  fun authorizeSideEffect() = authorize()
}

interface WirelessDriver {
  val modes: Int

  /** Side-effect-free, including while awaiting user authorization. */
  suspend fun preflight(attempt: WirelessAttempt): WirelessImpact

  /**
   * Creates a lease for this attempt. Call [WirelessAttempt.authorizeSideEffect] after any wait and
   * immediately before a network change. Until this method returns, the driver owns partial resources.
   * The runtime owns the returned lease and any socket or listener returned from its factories.
   */
  suspend fun prepare(
    attempt: WirelessAttempt,
    remote: InetAddress?,
    ssid: ByteArray?,
    passphrase: ByteArray?,
  ): WirelessBinding
}

class WirelessImpact(
  val mayInterrupt: Boolean,
  val credentialsAvailableBeforeInterrupt: Boolean,
  val authorized: Boolean,
  /** Optional non-blocking read of the current authorization, such as an atomic permission flag. */
  val authorizationCurrent: () -> Boolean = { authorized },
)

fun TransportRuntime.registerWireless(driver: WirelessDriver): AutoCloseable = installWireless(driver)

suspend fun TransportRuntime.requestWireless(
  peer: PeerConnection<*>,
  wireMode: Int,
  localListens: Boolean,
  localDriver: Int,
) = beginWireless(peer, wireMode, localListens, localDriver)

/**
 * Returns the server's currently published wireless session for this device.
 * Pass this connection to [requestWireless] on the runtime that created the server. The
 * connection identifies one handshake and cannot request an upgrade on a replacement session.
 */
fun <F : Any> TransportServer<F>.wirelessPeer(peerDeviceId: String): PeerConnection<F>? =
  connectionForUpgrade(peerDeviceId)?.takeIf { it.isLive() && it.upgradeCoordinator != null }

/** Wrap a record link actually backed by the platform's BLE transport, before handshake or accept. */
fun bleControlLink(link: RecordLink): RecordLink = PhysicalBleLink(link)
