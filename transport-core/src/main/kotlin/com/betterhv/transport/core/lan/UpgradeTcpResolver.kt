package com.betterhv.transport.core.lan

import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.session.PairingKey
import com.betterhv.transport.core.session.PairingKeyStore
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.session.TcpUpgradeDriver
import com.betterhv.transport.core.session.UpgradeDialBinding
import com.betterhv.transport.core.session.UpgradeListenBinding
import com.betterhv.transport.core.session.failUpgrade
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** This endpoint's upgrade registry, independent of the public legacy attach listener. */
internal class UpgradeTcpResolver(
  private val localId: String,
  private val codec: WireCodec<*>,
  private val wallClock: () -> Long = System::currentTimeMillis,
  private val currentPairing: (PairingKey) -> Boolean,
) {
  private class Entry(val connection: PeerConnection<*>, val order: Long)
  private class Published(val order: Long, var connection: PeerConnection<*>?)
  private val connections = ConcurrentHashMap<Long, Entry>()
  private val verifiedClients = mutableMapOf<String, Published>()
  private var order = 0L

  @Synchronized
  fun register(connection: PeerConnection<*>) {
    order = Math.incrementExact(order)
    check(connections.putIfAbsent(connection.session.sessionId, Entry(connection, order)) == null)
  }

  @Synchronized
  fun remove(connection: PeerConnection<*>) {
    val entry = connections[connection.session.sessionId]?.takeIf { it.connection === connection } ?: return
    connections.remove(connection.session.sessionId, entry)
    val peerId = connection.peerDeviceId
    val published = verifiedClients[peerId]
    if (published?.connection === connection) published.connection = null
    if (connections.values.none { it.connection.peerDeviceId == peerId }) verifiedClients.remove(peerId)
  }

  fun publishClient(connection: PeerConnection<*>) {
    val replaced = synchronized(this) {
      val registered = connections[connection.session.sessionId] ?: return
      if (registered.connection !== connection || !connection.isLive()) return
      val peerId = connection.peerDeviceId
      val published = verifiedClients[peerId]
      if (published != null && registered.order < published.order) connection
      else verifiedClients.put(peerId, Published(registered.order, connection))?.connection
    }
    replaced?.close()
  }

  fun publishFallback(connection: PeerConnection<*>) {
    val replaced = synchronized(this) {
      if (!connection.isLive()) return
      order = Math.incrementExact(order)
      verifiedClients.put(connection.peerDeviceId, Published(order, null))?.connection
    }
    replaced?.close()
  }

  fun revoke(peerId: String) {
    connections.values.filter { it.connection.peerDeviceId == peerId }.forEach { it.connection.close() }
  }

  fun isCurrent(connection: PeerConnection<*>, pairing: PairingKey): Boolean {
    val current = synchronized(this) {
      val entry = connections[connection.session.sessionId] ?: return false
      entry.connection === connection && entry.order >= (verifiedClients[connection.peerDeviceId]?.order ?: 0)
    }
    return current && connection.isLive() && currentPairing(pairing)
  }

  fun listener(
    connection: PeerConnection<*>,
    pairing: PairingKey,
    binding: UpgradeListenBinding,
    authorizeOpen: () -> Unit = {},
  ): UpgradeTcpListener {
    require(isCurrent(connection, pairing))
    authorizeOpen()
    return UpgradeTcpListener(localId, codec, connection, pairing, binding, wallClock) {
      isCurrent(connection, pairing)
    }
  }

  suspend fun dial(
    connection: PeerConnection<*>,
    pairing: PairingKey,
    binding: UpgradeDialBinding,
    port: Int,
    nonce: ByteArray,
    authorizeOpen: () -> Unit,
  ): UpgradeTcpSocket {
    require(isCurrent(connection, pairing))
    val local = scopedAddress(binding.localAddress, binding.interfaceIndex)
    val remote = scopedAddress(binding.remoteAddress, binding.interfaceIndex)
    authorizeOpen()
    val socket = binding.newSocket?.invoke() ?: Socket()
    return try {
      socket.upgradeIo {
        require(!socket.isClosed && !socket.isConnected) { "Driver must supply an unconnected socket" }
        // A platform network binding (such as Android Network.bindSocket) may leave the IP unbound.
        authorizeOpen()
        if (!socket.isBound) socket.bind(InetSocketAddress(local, 0))
        checkSocketAddress(local, socket.localAddress)
        TcpRecordLink.configure(socket)
        authorizeOpen()
        socket.connect(InetSocketAddress(remote, port), 1500)
        checkSocketAddress(local, socket.localAddress)
        checkSocketAddress(remote, socket.inetAddress)
        socket.soTimeout = TcpAttach.ATTACH_TIMEOUT_MILLIS
        val session = connection.session
        val ticket = SessionTicketData(
          SessionTicketCodec.VERSION, SessionKeys.sessionIdBytes(session.sessionId), session.peerDeviceId,
          localId, wallClock() + TcpAttach.ATTACH_TIMEOUT_MILLIS, port, nonce,
        )
        socket.getOutputStream().apply {
          write(SessionTicketCodec.seal(pairing.psk, ticket, codec, session.config))
          flush()
        }
        val input = DataInputStream(BufferedInputStream(socket.getInputStream(), TcpRecordLink.BUFFER_BYTES))
        val salt = ByteArray(TcpAttach.SALT_BYTES).also(input::readFully)
        socket.soTimeout = 0
        UpgradeTcpSocket(TcpRecordLink(socket, PeerConnection.LABEL_LAN, input), salt)
      }
    } catch (error: Throwable) {
      runCatching { socket.close() }
      throw error
    }
  }
}

private fun scopedAddress(address: InetAddress, interfaceIndex: Int): InetAddress {
  if (address !is Inet6Address || !address.isLinkLocalAddress) return address
  if (interfaceIndex <= 0 || address.scopeId != 0 && address.scopeId != interfaceIndex) {
    failUpgrade(TransportErrorCode.ERROR_INVALID_ENDPOINT, "Missing or conflicting link-local interface scope")
  }
  return Inet6Address.getByAddress(null, address.address, interfaceIndex)
}

private fun checkSocketAddress(expected: InetAddress, actual: InetAddress?) {
  if (expected != actual || expected is Inet6Address && expected.isLinkLocalAddress &&
    expected.scopeId != (actual as? Inet6Address)?.scopeId
  ) failUpgrade(TransportErrorCode.ERROR_INVALID_ENDPOINT, "Socket endpoint differs from selected address or scope")
}

internal class TcpUpgradeEndpoint(
  val resolver: UpgradeTcpResolver,
  val driver: TcpUpgradeDriver,
  val pairing: PairingKey,
  val clock: () -> Long,
)

internal class UpgradeTcpSocket(val link: TcpRecordLink, val salt: ByteArray)

internal class UpgradeTcpListener(
  private val localId: String,
  codec: WireCodec<*>,
  connection: PeerConnection<*>,
  pairing: PairingKey,
  binding: UpgradeListenBinding,
  wallClock: () -> Long,
  current: () -> Boolean,
) : AutoCloseable {
  private val session = connection.session
  private val closed = AtomicBoolean()
  private val server = (binding.newListener?.invoke() ?: ServerSocket()).apply {
    try {
      if (binding.newListener == null) bind(InetSocketAddress(binding.address, 0), 4)
      require(isBound && !isClosed && localPort > 0 && inetAddress == binding.address) {
        "Driver must supply a listening socket on the selected address"
      }
      soTimeout = 250
    } catch (error: Throwable) {
      runCatching { close() }
      throw error
    }
  }
  private val authenticator = TicketAuthenticator(
    PairingKeyStore { id ->
      pairing.takeIf { current() && SessionKeys.keyId(it.psk, session.config.kdfDomain) == id }
    },
    clock = wallClock, nonceCapacity = 1, codec = codec, config = session.config,
    sessionActive = { it.contentEquals(SessionKeys.sessionIdBytes(session.sessionId)) && current() },
  )

  val port: Int = server.localPort

  suspend fun accept(claim: (SessionTicketData) -> Boolean): UpgradeTcpSocket {
    var accepted: UpgradeTcpSocket? = null
    try {
      return withContext(Dispatchers.IO) {
        while (accepted == null) {
          val socket = try {
            server.accept()
          } catch (_: SocketTimeoutException) {
            kotlinx.coroutines.currentCoroutineContext().ensureActive()
            continue
          }
          accepted = handle(socket, claim)
        }
        checkNotNull(accepted)
      }
    } catch (error: Throwable) {
      accepted?.link?.close()
      throw error
    }
  }

  private suspend fun handle(socket: Socket, claim: (SessionTicketData) -> Boolean): UpgradeTcpSocket? {
    var claimed = false
    return try {
      socket.upgradeIo {
        socket.soTimeout = TcpAttach.ATTACH_TIMEOUT_MILLIS
        val input = DataInputStream(BufferedInputStream(socket.getInputStream(), TcpRecordLink.BUFFER_BYTES))
        val ticket = authenticator.authenticate(SessionTicketCodec.readEnvelope(input), localId) {
          it.listenerPort == port && socket.localAddress == server.inetAddress && claim(it)
        }
        if (ticket == null) {
          socket.close()
          null
        } else {
          claimed = true
          TcpRecordLink.configure(socket)
          val salt = TransportCrypto.randomBytes(TcpAttach.SALT_BYTES)
          socket.getOutputStream().apply { write(salt); flush() }
          socket.soTimeout = 0
          UpgradeTcpSocket(TcpRecordLink(socket, PeerConnection.LABEL_LAN, input), salt)
        }
      }
    } catch (error: Exception) {
      runCatching { socket.close() }
      if (claimed || error is CancellationException) throw error
      null
    }
  }

  override fun close() {
    if (closed.compareAndSet(false, true)) server.close()
  }
}

private suspend fun <T> Socket.upgradeIo(block: () -> T): T = withContext(Dispatchers.IO) {
  suspendCancellableCoroutine { continuation ->
    continuation.invokeOnCancellation { runCatching { close() } }
    try {
      if (continuation.isActive) continuation.resume(block())
    } catch (error: Throwable) {
      continuation.resumeWithException(error)
    }
  }
}
