package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.UpgradeProfile
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.lan.LanAnnouncer
import com.betterhv.transport.core.lan.TcpAttachListener
import com.betterhv.transport.core.lan.TcpUpgradeEndpoint
import com.betterhv.transport.core.lan.UpgradeTcpResolver
import com.betterhv.transport.core.pairing.PairingException
import com.betterhv.transport.core.pairing.PairingRecords
import com.betterhv.transport.core.wire.PairingData
import com.betterhv.transport.core.wire.PairingMessage
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

class TransportServer<F : Any>(
  parentScope: CoroutineScope,
  private val codec: WireCodec<F>,
  private val host: TransportHost<F>,
  private val config: TransportConfig = TransportConfig.DEFAULT,
  tcpPort: Int = config.lanPort,
  discoveryPort: Int = config.discoveryPort,
  labelFor: (Socket) -> String = {
    if (it.localAddress?.hostAddress?.startsWith("192.168.49.") == true) PeerConnection.LABEL_P2P
    else PeerConnection.LABEL_LAN
  },
  clockSkewMillis: Long = 120_000L,
  private val clock: () -> Long = System::currentTimeMillis,
  private val enablePipes: Boolean = false,
  private val keepaliveMillis: Long = PeerConnection.DEFAULT_KEEPALIVE_MILLIS,
  private val halfOpenMillis: Long = PeerConnection.DEFAULT_HALF_OPEN_MILLIS,
) : AutoCloseable {
  private var runtime: UpgradeProfile? = null
  private var tcpUpgrade: ((PairingKey) -> TcpUpgradeEndpoint?)? = null
  private var revokeUpgrade: ((String) -> Unit)? = null

  @JvmSynthetic
  internal fun installTcpDriver(
    driver: () -> TcpUpgradeDriver?,
    clock: () -> Long,
    wallClock: () -> Long,
  ) {
    check(runtime != null && tcpUpgrade == null)
    val resolver = UpgradeTcpResolver(host.deviceId, codec, wallClock) { pairing ->
      host.pairings().resolve(SessionKeys.keyId(pairing.psk, config.kdfDomain)) == pairing
    }
    tcpUpgrade = { peer ->
      driver()?.let { current ->
        TcpUpgradeEndpoint(resolver, current, PairingKey(peer.deviceId, peer.psk.copyOf()), clock)
      }
    }
    revokeUpgrade = resolver::revoke
  }

  @JvmSynthetic
  internal fun revokeUpgrade(peerId: String) {
    revokeUpgrade?.invoke(peerId)
  }

  @JvmSynthetic
  internal fun connectionForUpgrade(peerId: String): PeerConnection<F>? = connections[peerId]

  @JvmSynthetic
  internal fun installRuntime(profile: UpgradeProfile) {
    check(runtime == null)
    runtime = profile
    listener.installActivationGate(::awaitTicketActivation)
    listener.installTicketGate { ticket ->
      sessions[SessionKeys.sessionIdLong(ticket.sessionId)]?.connection?.isUpgradeNonce(ticket.connectionNonce) == false
    }
  }

  private val scope = CoroutineScope(parentScope.coroutineContext + SupervisorJob(parentScope.coroutineContext[Job]))
  private val pairingMutex = Mutex()
  private val replayGuard = HandshakeReplayGuard(clockSkewMillis = clockSkewMillis)
  private val connections = ConcurrentHashMap<String, PeerConnection<F>>()
  private val sessions = ConcurrentHashMap<Long, PreparedSession<F>>()
  private val deviceActivations = mutableMapOf<String, DeviceActivation>()
  private var activationOrder = 0L
  private val controls = ConcurrentHashMap.newKeySet<RecordLink>()
  private val mutableConnected = MutableStateFlow<Map<String, List<String>>>(emptyMap())
  val connected: StateFlow<Map<String, List<String>>> = mutableConnected.asStateFlow()

  private val listener = TcpAttachListener(
    scope, PairingKeyStore { host.pairings().resolve(it) }, host.deviceId, { id ->
      sessions[id]?.takeIf { it.canResolveTicket() }?.session
    },
    { session, link, cipher ->
      val prepared = sessions[session.sessionId]
      if (prepared?.session === session && prepared.canResolveTicket()) prepared.connection.attach(link, cipher)
      else link.close()
    },
    codec, config, tcpPort, labelFor, onControl = { accept(it) },
  )
  private val announcer = LanAnnouncer(
    scope, { checkNotNull(host.discovery(listener.boundPort)) }, codec, config, discoveryPort, host::log,
  )
  val boundTcpPort: Int get() = listener.boundPort
  val boundDiscoveryPort: Int get() = announcer.boundPort

  fun start() {
    listener.start()
    runCatching {
      if (host.discovery(listener.boundPort) != null) announcer.start()
    }.onFailure { host.log("LAN discovery unavailable: ${it.message}") }
  }

  /** A platform supplies one reliable control link for each subscribed BLE or TCP peer. */
  fun accept(link: RecordLink): Job {
    controls.add(link)
    val job = scope.launch {
      try {
        acceptControl(link)
      } catch (error: CancellationException) {
        throw error
      } catch (error: Exception) {
        host.log("Control link failed: ${error.message}")
      }
    }
    job.invokeOnCompletion { cause ->
      if (controls.remove(link) || cause != null) link.close()
    }
    return job
  }

  private suspend fun acceptControl(link: RecordLink) {
    val flights = ControlFlights(link, codec, config)
    var nextPairingMessageId = 1
    while (true) {
      val first = withTimeoutOrNull(TransportClient.CONTROL_TIMEOUT_MILLIS) { link.receive() } ?: return
      if (RecordCodec.hasUpgradeFlag(first)) return
      if (PairingRecords.isPairingRecord(first, config)) {
        val init = withTimeoutOrNull(TransportClient.PAIRING_STEP_TIMEOUT_MILLIS) {
          flights.receivePairing(first)
        } ?: return
        pairingMutex.withLock {
          nextPairingMessageId = servePairing(flights, init, nextPairingMessageId)
        }
      } else {
        val records = withTimeoutOrNull(TransportClient.CONTROL_TIMEOUT_MILLIS) {
          flights.receiveHello(first, expectResponse = false)
        } ?: return
        val advertisedKeepalive = if (keepaliveMillis == PeerConnection.DEFAULT_KEEPALIVE_MILLIS) {
          DEFAULT_HELLO_KEEPALIVE_MILLIS
        } else {
          keepaliveMillis.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
        }
        val pairings = host.pairings()
        var pairing: PairingKey? = null
        val engine = ServerHandshake(
          PairingKeyStore { id -> pairings.resolve(id).also { pairing = it } },
          host.capabilities().withDataPipes(enablePipes), codec,
          replayGuard = replayGuard, maxFragmentBody = ProtocolSession.fragmentBody(link.maxRecordBytes),
          keepaliveMillis = advertisedKeepalive, clock = clock, config = config,
        )
        val flight = try {
          engine.acceptRegistered(records, host::helloPayload, host::listenerTicket, runtime)
        } catch (error: TransportException) {
          flights.reject(error.code, messageId = nextPairingMessageId++)
          continue
        } catch (error: RecordCodec.RecordException) {
          flights.reject(error.code, messageId = nextPairingMessageId++)
          continue
        }
        val prepared = prepareSession(flight)
        try {
          flights.send(flight.records)
          activateSession(link, prepared, pairing)
        } catch (error: Throwable) {
          abortPrepared(prepared)
          throw error
        }
        return
      }
    }
  }

  private suspend fun ControlFlights.reject(
    code: TransportErrorCode,
    attemptsLeft: Int = 0,
    messageId: Int = 1,
  ) = sendPairing(PairingMessage(PairingData.Result(error = code, attemptsLeft = attemptsLeft)), true, messageId)

  private suspend fun servePairing(
    flights: ControlFlights,
    init: PairingMessage,
    startingMessageId: Int,
  ): Int {
    var nextMessageId = startingMessageId
    try {
      val responder = host.pairingResponder()
        ?: throw PairingException(TransportErrorCode.ERROR_PENDING_APPROVAL, "Pairing code required")
      flights.sendPairing(responder.onInit(init), response = true, messageId = nextMessageId++)
      val confirm = withTimeoutOrNull(TransportClient.PAIRING_STEP_TIMEOUT_MILLIS) { flights.receivePairing() }
        ?: throw PairingException(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, "Pairing confirmation timed out")
      if (host.pairingResponder() !== responder) {
        throw PairingException(TransportErrorCode.ERROR_PENDING_APPROVAL, "Pairing was cancelled")
      }
      val (result, outcome) = responder.onConfirm(confirm)
      if (outcome != null) host.onPaired(outcome)
      else host.onPairingFailed((result.data as PairingData.Result).attemptsLeft)
      flights.sendPairing(result, response = true, messageId = nextMessageId++)
    } catch (error: PairingException) {
      flights.reject(error.code, error.attemptsLeft, nextMessageId++)
    }
    return nextMessageId
  }

  private class PreparedSession<F : Any>(
    val deviceId: String,
    val session: ProtocolSession,
    val connection: PeerConnection<F>,
    val legacyAccess: Boolean,
    val admission: UpgradeAdmission?,
  ) {
    val activated = CompletableDeferred<Boolean>()
    @Volatile var initialAttached = false
    var order = 0L

    fun canResolveTicket(): Boolean =
      connection.isLive() && connection.upgradeState != UpgradeConnectionState.Suspended &&
        (legacyAccess || admission != null && initialAttached && connection.allowsTickets())
  }

  private class DeviceActivation(var live: Int = 0, var published: Long = 0)

  @Synchronized
  private fun prepareSession(flight: ServerHandshakeFlight): PreparedSession<F> {
    val established = flight.session
    val deviceId = established.clientHello.deviceId
    val session = ProtocolSession(
      deviceId, SessionKeys.sessionIdLong(established.sessionId), established.keys, established.capabilities,
      initiator = false, config,
    )
    val connection = routedConnection(session, scope, codec, host.commands, keepaliveMillis, halfOpenMillis) { closed ->
      removeSession(session, closed)
    }
    val prepared = PreparedSession(deviceId, session, connection, flight.legacyAccess, flight.admission)
    // A fallback ticket can find this reservation, but a factory listener waits before sending its salt.
    if (sessions.putIfAbsent(session.sessionId, prepared) != null) {
      connection.close()
      throw HandshakeException(TransportErrorCode.ERROR_INTERNAL, "Session id already in use")
    }
    deviceActivations.getOrPut(deviceId) { DeviceActivation() }.live++
    if (!connection.isLive()) {
      removeSession(session, connection)
      throw HandshakeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Session unavailable")
    }
    return prepared
  }

  private suspend fun awaitTicketActivation(session: ProtocolSession): Boolean {
    val prepared = sessions[session.sessionId]?.takeIf { it.session === session } ?: return false
    return prepared.activated.await() && sessions[session.sessionId] === prepared && prepared.canResolveTicket()
  }

  private fun abortPrepared(prepared: PreparedSession<F>) {
    prepared.activated.complete(false)
    prepared.connection.close()
  }

  private fun removeSession(session: ProtocolSession, connection: PeerConnection<F>) {
    val removed = synchronized(this) {
      val prepared = sessions[session.sessionId]?.takeIf { it.connection === connection } ?: return
      sessions.remove(session.sessionId, prepared)
      prepared.activated.complete(false)
      val device = deviceActivations.getValue(prepared.deviceId)
      if (--device.live == 0) deviceActivations.remove(prepared.deviceId)
      connections.remove(prepared.deviceId, connection)
    }
    if (removed) {
      publishConnected()
      host.onSessionChanged(session.peerDeviceId, emptyList())
    }
  }

  private fun activateSession(link: RecordLink, prepared: PreparedSession<F>, pairing: PairingKey?) {
    check(prepared.connection.isLive())
    synchronized(this) {
      prepared.order = Math.incrementExact(activationOrder).also { activationOrder = it }
    }
    val cipher = prepared.session.handshakeLinkCipher(link.maxRecordBytes)
    val installed = prepared.connection.installUpgrade(prepared.admission, log = host::log) {
      publishSession(prepared)
    }
    if (installed && pairing != null) tcpUpgrade?.invoke(pairing)?.let { prepared.connection.installTcpUpgrade(it) }
    val medium = link.medium()
    check(prepared.connection.attachIfOpen(link, cipher, medium, medium.carrier()) != null)
    prepared.initialAttached = true
    if (prepared.legacyAccess) publishSession(prepared)
    prepared.activated.complete(prepared.connection.isOpen)
    controls.remove(link)
  }

  private fun publishSession(prepared: PreparedSession<F>) {
    val (published, finishClose) = synchronized(this) {
      if (sessions[prepared.session.sessionId] !== prepared || !prepared.connection.isLive()) return
      val device = deviceActivations.getValue(prepared.deviceId)
      if (prepared.order < device.published) {
        false to prepared.connection.sealClose()
      } else {
        val finish = connections[prepared.deviceId]?.sealClose()
        device.published = prepared.order
        connections[prepared.deviceId] = prepared.connection
        true to finish
      }
    }
    finishClose?.invoke()
    if (!published) return
    prepared.connection.scope.launch {
      prepared.connection.links.collect { links ->
        if (runtime != null && links.isEmpty()) {
          if (prepared.connection.upgradeState == UpgradeConnectionState.Suspended) publishConnected()
          return@collect
        }
        publishConnected()
        if (connections[prepared.deviceId] === prepared.connection) {
          host.onSessionChanged(prepared.deviceId, links)
        }
      }
    }
  }

  private fun publishConnected() {
    mutableConnected.value = connections.mapValues { it.value.links.value }
  }

  suspend fun openPipe(peerDeviceId: String, name: String, label: String? = null): DataPipe {
    val connection = connections[peerDeviceId]
      ?: throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Peer $peerDeviceId is not connected")
    return connection.openPipe(name, label)
  }

  suspend fun <T> notifyPeer(deviceId: String, notification: Notification<F, T>, value: T): Boolean =
    connections[deviceId]?.notify(notification.encode(value)) ?: false

  suspend fun <T> notifyAll(notification: Notification<F, T>, value: T) {
    val frame = notification.encode(value)
    connections.values.forEach { it.notify(frame) }
  }

  override fun close() {
    announcer.close()
    listener.close()
    controls.forEach { it.close() }
    scope.cancel()
    sessions.values.forEach(::abortPrepared)
  }

  private companion object {
    const val DEFAULT_HELLO_KEEPALIVE_MILLIS = 5_000
  }
}
