package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.UpgradeProfile
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.lan.TcpAttach
import com.betterhv.transport.core.pairing.PairingException
import com.betterhv.transport.core.pairing.PairingInitiator
import com.betterhv.transport.core.pairing.PairingOutcome
import com.betterhv.transport.core.wire.PairingData
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.TransportEndpoint
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class TransportClient<F : Any>(
  private val scope: CoroutineScope,
  private val codec: WireCodec<F>,
  private val deviceId: String,
  private val deviceName: String,
  val config: TransportConfig = TransportConfig.DEFAULT,
  val commands: CommandRegistry<F> = CommandRegistry(),
  private val enablePipes: Boolean = false,
  private val keepaliveMillis: Long = PeerConnection.DEFAULT_KEEPALIVE_MILLIS,
  private val halfOpenMillis: Long = PeerConnection.DEFAULT_HALF_OPEN_MILLIS,
) {
  private var runtime: UpgradeProfile? = null
  private var runtimeConfig: TransportConfig? = null

  @JvmSynthetic
  internal fun installRuntime(profile: UpgradeProfile, config: TransportConfig) {
    check(runtime == null)
    runtime = profile
    runtimeConfig = config
  }

  suspend fun pair(link: RecordLink, code: String): PairingOutcome {
    val config = runtimeConfig ?: this.config
    val srp = PairingInitiator(code, deviceId, deviceName, codec = codec, config = config)
    val flights = ControlFlights(link, codec, config)
    flights.sendPairing(srp.start(), response = false, messageId = 1)
    val reply = withTimeoutOrNull(PAIRING_STEP_TIMEOUT_MILLIS) { flights.receivePairing() }
      ?: throw PairingException(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, "Peer did not answer pairing request")
    val rejection = reply.data as? PairingData.Result
    if (rejection != null) throw PairingException(rejection.error, "Pairing rejected", rejection.attemptsLeft)
    flights.sendPairing(srp.onChallenge(reply), response = false, messageId = 2)
    val result = withTimeoutOrNull(PAIRING_STEP_TIMEOUT_MILLIS) { flights.receivePairing() }
      ?: throw PairingException(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, "Peer did not confirm pairing")
    return srp.onResult(result)
  }

  suspend fun handshake(
    link: RecordLink,
    peer: PairingKey,
    capabilities: TransportCapabilities = TransportCapabilities(),
    requestPayload: ByteArray? = null,
    listenerTicket: SessionTicketData? = null,
    timeoutMillis: Long = CONTROL_TIMEOUT_MILLIS,
  ): ConnectedPeer<F> {
    var pending: PeerConnection<F>? = null
    try {
      val profile = runtime
      val config = runtimeConfig ?: this.config
      val fragmentBody = link.maxRecordBytes - RecordCodec.HELLO_HEADER_BYTES
      val offered = capabilities.withDataPipes(enablePipes).let {
        when {
          profile == null -> it
          canCarryUpgrade(it.maxRecordBytes, fragmentBody) -> it.copy(features = it.features or FEATURE_LINK_UPGRADE)
          else -> it.copy(features = it.features and FEATURE_LINK_UPGRADE.inv())
        }
      }
      val engine = ClientHandshake(
        peer.psk, deviceId, offered, codec, requestPayload, listenerTicket,
        fragmentBody, config = config,
      )
      val flights = ControlFlights(link, codec, config)
      flights.send(engine.start())
      val reply = withTimeoutOrNull(timeoutMillis) { flights.receiveHello(expectResponse = true) }
        ?: throw HandshakeException(
          TransportErrorCode.ERROR_CONNECTION_TIMEOUT,
          "The peer did not answer the handshake",
        )
      val (established, admission) = if (profile == null) engine.complete(reply) to null
      else engine.completeRegistered(reply, profile)
      val session = ProtocolSession(
        peer.deviceId, SessionKeys.sessionIdLong(established.sessionId), established.keys,
        established.capabilities, initiator = true, config,
      )
      val connection = routedConnection(session, scope, codec, commands, keepaliveMillis, halfOpenMillis)
      pending = connection
      connection.installUpgrade(admission)
      connection.attach(link, session.handshakeLinkCipher(link.maxRecordBytes))
      return ConnectedPeer(connection, established)
    } catch (error: Throwable) {
      runCatching { pending?.close() }
      runCatching { link.close() }
      throw error
    }
  }

  suspend fun attachTcp(
    peer: ConnectedPeer<F>,
    pairingKey: ByteArray,
    endpoints: List<TransportEndpoint>,
    label: String = PeerConnection.LABEL_LAN,
    connectTimeoutMillis: Int = 1_500,
  ): List<Result<Unit>> = coroutineScope {
    val session = peer.connection.session
    endpoints.distinct().map { endpoint ->
      async {
        try {
          val (link, cipher) = dialTcp(session, pairingKey, endpoint, label, connectTimeoutMillis)
          if (!peer.connection.isOpen) {
            link.close()
            throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Session closed")
          }
          peer.connection.attach(link, cipher)
          Result.success(Unit)
        } catch (error: CancellationException) {
          throw error
        } catch (error: Exception) {
          Result.failure(error)
        }
      }
    }.awaitAll()
  }

  /** Races alternative addresses for one link and closes every losing socket. */
  suspend fun attachFirstTcp(
    peer: ConnectedPeer<F>,
    pairingKey: ByteArray,
    endpoints: List<TransportEndpoint>,
    label: String = PeerConnection.LABEL_LAN,
    connectTimeoutMillis: Int = 1_500,
    onFailure: (TransportEndpoint, Throwable) -> Unit = { _, _ -> },
  ): Boolean = coroutineScope {
    val candidates = endpoints.distinct()
    if (candidates.isEmpty()) return@coroutineScope false
    val won = AtomicBoolean()
    val remaining = AtomicInteger(candidates.size)
    val result = CompletableDeferred<Boolean>()
    val jobs = candidates.map { endpoint ->
      launch {
        try {
          val (link, cipher) = dialTcp(peer.connection.session, pairingKey, endpoint, label, connectTimeoutMillis)
          if (peer.connection.isOpen && won.compareAndSet(false, true)) {
            peer.connection.attach(link, cipher)
            result.complete(true)
          } else {
            link.close()
          }
        } catch (error: CancellationException) {
          throw error
        } catch (error: Exception) {
          onFailure(endpoint, error)
        } finally {
          if (remaining.decrementAndGet() == 0) result.complete(false)
        }
      }
    }
    try {
      withTimeoutOrNull(connectTimeoutMillis.toLong() + ATTACH_GRACE_MILLIS) { result.await() } ?: false
    } finally {
      jobs.forEach { it.cancel() }
    }
  }

  private suspend fun dialTcp(
    session: ProtocolSession,
    pairingKey: ByteArray,
    endpoint: TransportEndpoint,
    label: String,
    connectTimeoutMillis: Int,
  ) = TcpAttach.dial(
    endpoint.host, endpoint.port, label, session, pairingKey, deviceId, session.peerDeviceId,
    connectTimeoutMillis = connectTimeoutMillis, codec = codec,
  )

  suspend fun <Q, R> call(peer: ConnectedPeer<F>, command: Command<F, Q, R>, request: Q): R =
    peer.call(command, request)

  suspend fun <T> notify(peer: ConnectedPeer<F>, notification: Notification<F, T>, value: T): Boolean =
    peer.notify(notification, value)

  companion object {
    internal const val CONTROL_TIMEOUT_MILLIS = 10_000L
    internal const val PAIRING_STEP_TIMEOUT_MILLIS = 15_000L
    private const val ATTACH_GRACE_MILLIS = 500L
  }
}

class ConnectedPeer<F : Any>(val connection: PeerConnection<F>, val handshake: ClientSession) : AutoCloseable {
  suspend fun <Q, R> call(command: Command<F, Q, R>, request: Q): R =
    connection.open().use { command.call(it, request) }

  suspend fun <T> notify(notification: Notification<F, T>, value: T): Boolean =
    connection.notify(notification.encode(value))

  suspend fun openPipe(name: String, label: String? = null): DataPipe = connection.openPipe(name, label)

  override fun close() = connection.close()
}
