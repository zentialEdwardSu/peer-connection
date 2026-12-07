package com.betterhv.transport.core.lan

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.WireCodec
import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.session.LinkCipher
import com.betterhv.transport.core.session.PairingKeyStore
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.session.ProtocolSession
import com.betterhv.transport.core.session.RecordLink
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Length-prefixed v4 records over one TCP connection (LAN or Wi-Fi Direct). A big-endian `u32`
 * length precedes every record; one record is written and flushed per [send].
 */
class TcpRecordLink(
  private val socket: Socket,
  override val label: String,
  input: DataInputStream? = null,
) : RecordLink {
  private val input = input ?: DataInputStream(BufferedInputStream(socket.getInputStream(), BUFFER_BYTES))
  private val output = DataOutputStream(BufferedOutputStream(socket.getOutputStream(), BUFFER_BYTES))
  private val writeLock = Mutex()

  override val maxRecordBytes: Int = MAX_RECORD_BYTES

  val remoteAddress: String get() = socket.inetAddress?.hostAddress ?: "unknown"

  val remotePort: Int get() = socket.port

  override suspend fun send(record: ByteArray) {
    require(record.size in 1..MAX_RECORD_BYTES) { "Invalid record length ${record.size}" }
    writeLock.withLock {
      socket.io {
        output.writeInt(record.size)
        output.write(record)
        output.flush()
      }
    }
  }

  override suspend fun receive(): ByteArray? = socket.io {
    try {
      val length = input.readInt()
      if (length !in 1..MAX_RECORD_BYTES) throw IOException("Invalid record length $length")
      ByteArray(length).also(input::readFully)
    } catch (_: EOFException) {
      null
    } catch (error: SocketException) {
      // Our own close() surfaces as "Socket closed"; anything else (reset, abort) is a fault
      // the session should report.
      if (closed) null else throw error
    }
  }

  @Volatile private var closed = false

  override fun close() {
    closed = true
    runCatching { socket.close() }
  }

  companion object {
    /** Matches the record codec's 64 KiB message limit plus the record header. */
    const val MAX_RECORD_BYTES = 64 * 1024 + 64
    const val BUFFER_BYTES = 256 * 1024
    const val SOCKET_BUFFER_BYTES = 1024 * 1024

    fun configure(socket: Socket) {
      socket.tcpNoDelay = true
      socket.sendBufferSize = SOCKET_BUFFER_BYTES
      socket.receiveBufferSize = SOCKET_BUFFER_BYTES
      socket.keepAlive = true
    }
  }
}

/**
 * Attaches a TCP connection to an established session.
 *
 * The dialer sends a [SessionTicketData] sealed under the session's ticket key with a fresh
 * connection nonce; the listener answers with a random 16-byte salt. Both salts derive the link
 * key, so a replayed attach can never produce a usable link. No second handshake is needed.
 */
object TcpAttach {
  const val SALT_BYTES = 16
  private const val TICKET_TTL_MILLIS = 10 * 60_000L

  /** Dialer side; throws on any connect or attach failure. */
  suspend fun dial(
    host: String,
    port: Int,
    label: String,
    session: ProtocolSession,
    pairingKey: ByteArray,
    localDeviceId: String,
    peerDeviceId: String,
    connectTimeoutMillis: Int = CONNECT_TIMEOUT_MILLIS,
    clock: () -> Long = System::currentTimeMillis,
    codec: WireCodec<*> = DefaultBinaryWireCodec,
  ): Pair<TcpRecordLink, LinkCipher> = openSocket { socket ->
    TcpRecordLink.configure(socket)
    socket.connect(InetSocketAddress(host, port), connectTimeoutMillis)
    socket.soTimeout = ATTACH_TIMEOUT_MILLIS
    val nonce = TransportCrypto.randomBytes(SALT_BYTES)
    val ticket = SessionTicketData(
      SessionTicketCodec.VERSION, SessionKeys.sessionIdBytes(session.sessionId), peerDeviceId,
      localDeviceId, clock() + TICKET_TTL_MILLIS, port, nonce,
    )
    val output = socket.getOutputStream()
    output.write(SessionTicketCodec.seal(pairingKey, ticket, codec, session.config))
    output.flush()
    val input = DataInputStream(BufferedInputStream(socket.getInputStream(), TcpRecordLink.BUFFER_BYTES))
    val salt = ByteArray(SALT_BYTES).also(input::readFully)
    socket.soTimeout = 0
    val link = TcpRecordLink(socket, label, input)
    link to session.linkCipher(PeerConnection.LABEL_TCP, nonce + salt, link.maxRecordBytes)
  }

  /**
   * Opens a control connection: the same pairing and handshake records BLE carries, framed as
   * TCP records. It also supports peers without Bluetooth.
   */
  suspend fun dialControl(
    host: String,
    port: Int,
    label: String = PeerConnection.LABEL_LAN,
    connectTimeoutMillis: Int = CONNECT_TIMEOUT_MILLIS,
    config: TransportConfig = TransportConfig.DEFAULT,
  ): TcpRecordLink = openSocket { socket ->
    TcpRecordLink.configure(socket)
    socket.connect(InetSocketAddress(host, port), connectTimeoutMillis)
    socket.getOutputStream().apply {
      write(config.tcpControlMagic)
      flush()
    }
    TcpRecordLink(socket, label)
  }

  private const val CONNECT_TIMEOUT_MILLIS = 1_500
  internal const val ATTACH_TIMEOUT_MILLIS = 3_000
}

/**
 * Single-port listener for [TcpAttach]. Each accepted connection is authenticated before it is
 * handed to [onLink]; failures close the socket without telling the dialer which check failed.
 */
class TcpAttachListener(
  private val scope: CoroutineScope,
  pairings: PairingKeyStore,
  private val listenerDeviceId: String,
  private val session: (sessionId: Long) -> ProtocolSession?,
  private val onLink: (ProtocolSession, TcpRecordLink, LinkCipher) -> Unit,
  codec: WireCodec<*> = DefaultBinaryWireCodec,
  private val config: TransportConfig = TransportConfig.DEFAULT,
  private val port: Int = config.lanPort,
  private val labelFor: (Socket) -> String = { "lan" },
  clock: () -> Long = System::currentTimeMillis,
  /** Receives control connections (pairing + handshake over TCP); null rejects them. */
  private val onControl: ((TcpRecordLink) -> Unit)? = null,
) : AutoCloseable {
  private val authenticator = TicketAuthenticator(
    pairings = pairings,
    clock = clock,
    codec = codec,
    config = config,
    sessionActive = { id -> session(SessionKeys.sessionIdLong(id)) != null },
  )
  private val pendingHandshakes = Semaphore(MAX_PENDING_HANDSHAKES)
  private var ticketGate: (SessionTicketData) -> Boolean = { true }
  private var activationGate: (suspend (ProtocolSession) -> Boolean)? = null

  @JvmSynthetic
  internal fun installActivationGate(gate: suspend (ProtocolSession) -> Boolean) {
    check(activationGate == null && server == null)
    activationGate = gate
  }

  internal fun installTicketGate(gate: (SessionTicketData) -> Boolean) {
    check(server == null)
    ticketGate = gate
  }

  private var server: ServerSocket? = null
  private var job: Job? = null

  val boundPort: Int get() = server?.localPort ?: -1

  /** Binds the port; throws when it is taken so the caller can report it instead of looping. */
  @Synchronized
  fun start() {
    check(server == null) { "Listener already started" }
    val socket = ServerSocket()
    try {
      socket.reuseAddress = true
      socket.soTimeout = 500
      socket.bind(InetSocketAddress(port), BACKLOG)
    } catch (error: IOException) {
      runCatching { socket.close() }
      throw error
    }
    server = socket
    job = scope.launch(Dispatchers.IO) {
      while (isActive) {
        pendingHandshakes.acquire()
        val accepted = try {
          socket.accept()
        } catch (_: SocketTimeoutException) {
          pendingHandshakes.release()
          continue
        } catch (_: IOException) {
          pendingHandshakes.release()
          break
        } catch (error: Throwable) {
          pendingHandshakes.release()
          throw error
        }
        val handlerJob = launch(Dispatchers.IO) {
          val gate = activationGate
          if (gate == null) handle(accepted) else handleWithActivation(accepted, gate)
        }
        handlerJob.invokeOnCompletion { pendingHandshakes.release() }
      }
    }.also { running -> running.invokeOnCompletion { runCatching { socket.close() } } }
  }

  private fun handle(socket: Socket) {
    try {
      readAttach(socket)?.let { handoff(socket, it) }
    } catch (cancelled: CancellationException) {
      runCatching { socket.close() }
      throw cancelled
    } catch (_: Throwable) {
      runCatching { socket.close() }
    }
  }

  private suspend fun handleWithActivation(socket: Socket, gate: suspend (ProtocolSession) -> Boolean) {
    try {
      val pending = readAttach(socket) ?: return
      val ready = withTimeoutOrNull(TcpAttach.ATTACH_TIMEOUT_MILLIS.toLong()) { gate(pending.session) }
      if (ready != true || session(pending.session.sessionId) !== pending.session || !ticketGate(pending.ticket)) {
        return socket.close()
      }
      handoff(socket, pending)
    } catch (cancelled: CancellationException) {
      runCatching { socket.close() }
      throw cancelled
    } catch (_: Throwable) {
      runCatching { socket.close() }
    }
  }

  private class PendingAttach(
    val input: DataInputStream,
    val session: ProtocolSession,
    val ticket: SessionTicketData,
  )

  /** A null result means the socket was closed or handed off as a control link. */
  private fun readAttach(socket: Socket): PendingAttach? {
    socket.soTimeout = TcpAttach.ATTACH_TIMEOUT_MILLIS
    val input = DataInputStream(BufferedInputStream(socket.getInputStream(), UNAUTHENTICATED_BUFFER_BYTES))
    input.mark(config.tcpControlMagic.size)
    if (input.readUnsignedByte() == (config.tcpControlMagic[0].toInt() and 0xff)) {
      val rest = ByteArray(config.tcpControlMagic.size - 1).also(input::readFully)
      val handler = onControl
      if (handler == null || !rest.contentEquals(config.tcpControlMagic.copyOfRange(1, config.tcpControlMagic.size))) {
        socket.close()
      } else {
        handler(recordLink(socket, input))
      }
      return null
    }
    input.reset()
    val envelope = SessionTicketCodec.readEnvelope(input)
    val ticket = authenticator.authenticate(envelope, listenerDeviceId) {
      it.listenerPort == socket.localPort && ticketGate(it)
    }
    val active = ticket?.let { session(SessionKeys.sessionIdLong(it.sessionId)) }
    if (ticket == null || active == null || active.peerDeviceId != ticket.peerDeviceId) {
      socket.close()
      return null
    }
    return PendingAttach(input, active, ticket)
  }

  private fun handoff(socket: Socket, pending: PendingAttach) {
    TcpRecordLink.configure(socket)
    val salt = TransportCrypto.randomBytes(TcpAttach.SALT_BYTES)
    socket.getOutputStream().apply {
      write(salt)
      flush()
    }
    val link = recordLink(socket, pending.input, configured = true)
    val cipher = pending.session.linkCipher(
      PeerConnection.LABEL_TCP, pending.ticket.connectionNonce + salt, link.maxRecordBytes,
    )
    onLink(pending.session, link, cipher)
  }

  private fun recordLink(socket: Socket, input: DataInputStream, configured: Boolean = false): TcpRecordLink {
    if (!configured) TcpRecordLink.configure(socket)
    socket.soTimeout = 0
    val label = labelFor(socket)
    val upgradedInput = DataInputStream(BufferedInputStream(input, TcpRecordLink.BUFFER_BYTES))
    return TcpRecordLink(socket, label, upgradedInput)
  }

  @Synchronized
  override fun close() {
    runCatching { server?.close() }
    server = null
    job?.cancel()
    job = null
    authenticator.reset()
  }

  companion object {
    const val DEFAULT_PORT = 39817
    private const val BACKLOG = 16
    private const val MAX_PENDING_HANDSHAKES = 16
    private const val UNAUTHENTICATED_BUFFER_BYTES = 8 * 1024
  }
}

private suspend fun <T> Socket.io(block: () -> T): T = withContext(Dispatchers.IO) {
  suspendCancellableCoroutine { continuation ->
    continuation.invokeOnCancellation { runCatching { close() } }
    if (continuation.isActive) {
      try {
        continuation.resume(block())
      } catch (error: Throwable) {
        runCatching { close() }
        continuation.resumeWithException(error)
      }
    }
  }
}

private suspend fun <T> openSocket(block: (Socket) -> T): T {
  val socket = Socket()
  try {
    return socket.io { block(socket) }
  } catch (error: Throwable) {
    runCatching { socket.close() }
    throw error
  }
}
