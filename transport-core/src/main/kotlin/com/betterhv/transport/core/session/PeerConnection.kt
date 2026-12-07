package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.lan.TcpUpgradeEndpoint
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicBoolean
import java.util.IdentityHashMap

/** The exchange cannot continue: its link closed, the peer reset it, or it timed out. */
class ExchangeException(val code: TransportErrorCode, message: String, cause: Throwable? = null) :
  IOException(message, cause)

/** Serves an exchange the peer opened; [first] is the frame that opened it. */
fun interface ExchangeResponder<F : Any> {
  suspend fun serve(exchange: Exchange<F>, first: F)
}

/**
 * One request/response or stream conversation, identified by the record header's stream id.
 *
 * The initiator allocates ids (odd for the handshake client, even for the server), so both peers
 * can open exchanges without coordination. Stream id 0 carries unsolicited notifications. An
 * exchange is bound to the link it was opened on; if that link closes the exchange fails and the
 * caller retries on another link, which keeps every exchange strictly ordered.
 */
class Exchange<F : Any> internal constructor(
  val id: Int,
  private val owner: PeerConnection<F>,
  internal val link: PeerConnection<F>.AttachedLink,
) : AutoCloseable {
  private val inbound = Channel<F>(INBOUND_CAPACITY)

  val linkLabel: String get() = link.link.label

  /** Largest `StreamData.data` chunk that fits one message on this exchange's link. */
  val maxChunkBytes: Int get() = (link.cipher.maxFrameBytes - CHUNK_OVERHEAD).coerceIn(MIN_CHUNK, MAX_CHUNK)

  suspend fun send(frame: F) {
    try {
      link.enqueue(OutboundItem.Frame(id, frame))
    } catch (error: ClosedSendChannelException) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${link.link.label} closed", error)
    }
  }

  internal suspend fun sendControl(frame: F) {
    try {
      link.enqueue(OutboundItem.Frame(id, frame), control = true)
    } catch (error: ClosedSendChannelException) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${link.link.label} closed", error)
    }
  }

  /** Next frame of this exchange; a peer protocol error or stream reset is thrown. */
  suspend fun receive(timeoutMillis: Long = DEFAULT_TIMEOUT_MILLIS): F {
    val result = withTimeoutOrNull(timeoutMillis) { inbound.receiveCatching() }
      ?: throw ExchangeException(TransportErrorCode.ERROR_STALLED, "No reply within $timeoutMillis ms")
    val frame = result.getOrNull() ?: throw ExchangeException(
      TransportErrorCode.ERROR_CONNECTION_REFUSED,
      "Link ${link.link.label} closed",
      result.exceptionOrNull(),
    )
    val error = owner.codec.extractError(frame) ?: owner.codec.extractReset(frame)
    if (error != null) throw ExchangeException(error.code, error.message)
    return frame
  }

  /** Sends one frame and waits for the next one. */
  suspend fun request(frame: F, timeoutMillis: Long = DEFAULT_TIMEOUT_MILLIS): F {
    send(frame)
    return receive(timeoutMillis)
  }

  suspend fun fail(code: TransportErrorCode, message: String) {
    try {
      send(owner.codec.errorFrame(code, message))
    } catch (_: ExchangeException) {
      // The exchange is already closed.
    }
  }

  internal suspend fun deliver(frame: F) {
    runCatching { inbound.send(frame) }
  }

  internal fun abort(cause: Throwable?) {
    inbound.close(cause)
  }

  override fun close() {
    inbound.close()
    owner.release(this)
  }

  companion object {
    const val DEFAULT_TIMEOUT_MILLIS = 10_000L
    private const val INBOUND_CAPACITY = 64
    private const val CHUNK_OVERHEAD = 48
    private const val MIN_CHUNK = 256
    private const val MAX_CHUNK = 32 * 1024
  }
}

internal sealed interface OutboundItem<out F> {
  data class Frame<F>(val streamId: Int, val frame: F) : OutboundItem<F>
}

private class UpgradeWrite(val bytes: ByteArray, val written: CompletableDeferred<Unit>) : OutboundItem<Nothing>

private class CountedWrite<F>(val item: OutboundItem<F>, private val onDone: () -> Unit) : OutboundItem<F> {
  private val done = AtomicBoolean()
  fun finish() {
    if (done.compareAndSet(false, true)) onDone()
  }
}

internal data class OutboundRecord(
  val streamId: Int,
  val payload: ByteArray,
  val flags: Int = RecordCodec.FLAG_ENCRYPTED,
) : OutboundItem<Nothing>

/**
 * All links of one authenticated session: the BLE control link and any number of TCP links
 * (LAN or Wi-Fi Direct). Each link has its own reader and writer coroutine, so a slow BLE
 * notification never delays a LAN stream and no link is ever polled.
 */
class PeerConnection<F : Any>(
  val session: ProtocolSession,
  parentScope: CoroutineScope,
  internal val codec: WireCodec<F>,
  private val responder: ExchangeResponder<F>,
  private val onNotification: suspend (F) -> Unit = {},
  private val onClosed: (PeerConnection<F>) -> Unit = {},
  /** Diagnostics only: a link went away and why. */
  private val onLinkClosed: (label: String, reason: String) -> Unit = { _, _ -> },
  private val keepaliveMillis: Long = DEFAULT_KEEPALIVE_MILLIS,
  private val halfOpenMillis: Long = DEFAULT_HALF_OPEN_MILLIS,
  private val clock: () -> Long = { System.nanoTime() / NANOS_PER_MILLI },
  resolvePipeHandler: (String) -> (suspend (DataPipe) -> Unit)? = { null },
) : AutoCloseable {
  private val job = SupervisorJob(parentScope.coroutineContext[Job])
  internal val scope = CoroutineScope(parentScope.coroutineContext + job + Dispatchers.IO)
  private val nextId = AtomicInteger(if (session.initiator) 1 else 2)
  private val local = ConcurrentHashMap<Int, Exchange<F>>()
  private val remote = ConcurrentHashMap<Int, Exchange<F>>()
  private val attached = MutableStateFlow<List<AttachedLink>>(emptyList())
  private val labels = MutableStateFlow<List<String>>(emptyList())
  @Volatile private var closed = false
  private val closedSignal = kotlinx.coroutines.CompletableDeferred<Unit>()
  private var routeOrder = 0L
  private var generation = 0L
  private val upgradeNonces = mutableListOf<ByteArray>()

  @Synchronized
  internal fun reserveUpgradeNonce(nonce: ByteArray) {
    upgradeNonces += nonce.copyOf()
  }

  @Synchronized
  internal fun isUpgradeNonce(nonce: ByteArray): Boolean = upgradeNonces.any { it.contentEquals(nonce) }
  private val leases = IdentityHashMap<AutoCloseable, Int>()
  @Volatile internal var upgradeState = UpgradeConnectionState.Active
    private set

  private val pipes = PipeMultiplexer(this, resolvePipeHandler)
  private var upgrade: UpgradeControl? = null
  private var upgradeResolver: com.betterhv.transport.core.lan.UpgradeTcpResolver? = null

  @Synchronized
  internal fun registerUpgradeResolver(resolver: com.betterhv.transport.core.lan.UpgradeTcpResolver): Boolean {
    if (!isLive()) return false
    check(upgradeResolver == null)
    resolver.register(this)
    upgradeResolver = resolver
    return true
  }
  internal var upgradeCoordinator: TcpUpgradeCoordinator<F>? = null
    private set

  @JvmSynthetic
  internal fun installTcpUpgrade(endpoint: TcpUpgradeEndpoint) {
    synchronized(this) {
      val control = checkNotNull(upgrade)
      check(upgradeCoordinator == null)
      if (!registerUpgradeResolver(endpoint.resolver)) return
      upgradeCoordinator = TcpUpgradeCoordinator(this, control, endpoint).also { it.watchProvider() }
    }
  }

  @JvmSynthetic
  internal fun installUpgrade(
    admission: UpgradeAdmission?,
    log: (String) -> Unit = { java.util.logging.Logger.getLogger(PeerConnection::class.java.name).fine(it) },
    onProfileAccepted: () -> Unit = {},
  ): Boolean {
    if (admission == null) return false
    check(upgrade == null)
    check(
      admission.sessionId == session.sessionId && admission.keys === session.keys &&
        admission.initiator == session.initiator && admission.recordLimit == session.capabilities.maxRecordBytes,
    )
    upgrade = UpgradeControl(admission.profile, admission.recordLimit, session.initiator, onProfileAccepted, log)
    return true
  }

  internal fun allowsTickets(): Boolean = upgrade?.allowsTickets() ?: true

  val peerDeviceId: String get() = session.peerDeviceId

  /** Labels of the links that are currently up, fastest first. */
  val links: StateFlow<List<String>> = labels.asStateFlow()

  val isOpen: Boolean get() = !closed

  internal fun isLive(): Boolean = !closed && job.isActive

  val supportsPipes: Boolean get() = session.capabilities.features and FEATURE_DATA_PIPE != 0

  suspend fun openPipe(name: String, label: String? = null): DataPipe {
    if (upgradeState == UpgradeConnectionState.Suspended) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Session suspended")
    }
    return pipes.openPipe(name, label)
  }

  inner class AttachedLink internal constructor(val link: RecordLink, val cipher: LinkCipher) {
    internal val controlOutbound = Channel<OutboundItem<F>>(CONTROL_CAPACITY, onUndeliveredElement = ::undelivered)
    internal val outbound = Channel<OutboundItem<F>>(OUTBOUND_CAPACITY, onUndeliveredElement = ::undelivered)
    @Volatile internal var lastInbound = clock()
    @Volatile internal var lastOutbound = clock()
    @Volatile internal var reason: String? = null
    internal var highestRemoteId = 0
    internal var upgradeControl = false
    internal val done = Job(job)
    internal lateinit var route: LinkRoute
    @Volatile internal var state = LinkState.Ready
    private var pendingWrites = 0

    private fun beginWrite(readyOnly: Boolean = false): Boolean = synchronized(this@PeerConnection) {
      if (this !in attached.value || state == LinkState.Closed || readyOnly && state != LinkState.Ready) return false
      pendingWrites++
      true
    }

    private fun endWrite() {
      synchronized(this@PeerConnection) { pendingWrites-- }
      drainIfIdle(this)
    }

    internal fun hasPendingWrites(): Boolean = pendingWrites != 0

    internal suspend fun enqueue(item: OutboundItem<F>, control: Boolean = false, readyOnly: Boolean = false) {
      if (!beginWrite(readyOnly)) throw ClosedSendChannelException("Link unavailable")
      (if (control) controlOutbound else outbound).send(CountedWrite(item, ::endWrite))
    }

    internal suspend fun enqueuePipe(item: OutboundRecord, failure: CompletableDeferred<ExchangeException>) {
      if (!beginWrite()) throw ClosedSendChannelException("Link closed")
      val pending = CountedWrite(item, ::endWrite)
      select<Unit> {
        failure.onAwait {
          pending.finish()
          throw it
        }
        outbound.onSend(pending) {}
      }
    }

    internal fun tryControl(item: OutboundItem<F>): Boolean {
      if (!beginWrite()) return false
      val pending = CountedWrite(item, ::endWrite)
      if (controlOutbound.trySend(pending).isSuccess) return true
      pending.finish()
      return false
    }

    private fun undelivered(item: OutboundItem<F>) {
      (item as? CountedWrite)?.finish()
    }
  }

  init {
    scope.launch { keepalive() }
    scope.launch(start = CoroutineStart.UNDISPATCHED) {
      try {
        awaitCancellation()
      } finally {
        close()
      }
    }
  }

  /** Starts reading and writing [link]. The returned job completes when the link is detached. */
  fun attach(link: RecordLink, cipher: LinkCipher): Job {
    return attach(link, cipher, LinkMedium.OTHER, LinkCarrier.OTHER_RECORD)
  }

  internal fun attach(link: RecordLink, cipher: LinkCipher, medium: LinkMedium, carrier: LinkCarrier): Job =
    attachIfOpen(link, cipher, medium, carrier) ?: Job().apply { complete() }

  internal fun attachIfOpen(
    link: RecordLink,
    cipher: LinkCipher,
    medium: LinkMedium = LinkMedium.OTHER,
    carrier: LinkCarrier = LinkCarrier.OTHER_RECORD,
  ): Job? {
    val entry = AttachedLink(link, cipher)
    val registered = synchronized(this) {
      if (closed || !job.isActive || upgradeState == UpgradeConnectionState.Suspended) return@synchronized false
      registerRoute(entry, 0, medium, carrier, null)
      upgrade?.start(cipher, upgradeCoordinator?.capabilities ?: 0)?.let { caps ->
        entry.upgradeControl = true
        check(entry.tryControl(OutboundRecord(0, caps, RecordCodec.UPGRADE_FLAGS)))
      }
      true
    }
    if (!registered) {
      link.close()
      entry.done.complete()
      return null
    }
    startRecordLoops(entry)
    return entry.done
  }

  private fun startRecordLoops(entry: AttachedLink) {
    scope.launch { writeLoop(entry) }
    scope.launch { readLoop(entry) }
    if (entry.upgradeControl && entry.route.generation == 0L) scope.launch {
      val received = withTimeoutOrNull(TransportClient.CONTROL_TIMEOUT_MILLIS) {
        checkNotNull(upgrade).capsReceived.await()
        true
      }
      if (received != true) {
        entry.reason = "Upgrade CAPS timed out"
        detach(entry)
      }
    }
  }

  private fun registerRoute(
    entry: AttachedLink,
    generation: Long,
    medium: LinkMedium,
    carrier: LinkCarrier,
    lease: AutoCloseable?,
  ) {
    routeOrder = Math.incrementExact(routeOrder)
    entry.route = LinkRoute(routeOrder, generation, entry.link.label, medium, carrier, lease)
    if (lease != null) leases[lease] = (leases[lease] ?: 0) + 1
    attached.value = (attached.value + entry).sortedBy { rank(it.link.label) }
    publishRoutes()
  }

  private fun readyLinks(): List<AttachedLink> = attached.value.filter { it.state == LinkState.Ready }
    .sortedWith(compareByDescending<AttachedLink> { it.route.generation }.thenBy { rank(it.link.label) }
      .thenBy { it.route.instanceId })

  private fun publishRoutes() {
    labels.value = readyLinks().map { it.link.label }
  }

  @Synchronized
  internal fun nextUpgradeGeneration(): Long {
    generation = Math.incrementExact(generation)
    return generation
  }

  @Synchronized
  internal fun armUpgrade(): Boolean {
    if (closed || readyLinks().isEmpty()) return false
    upgradeState = UpgradeConnectionState.Armed
    return true
  }

  @Synchronized
  internal fun disarmUpgrade(generation: Long): (() -> Unit)? {
    if (closed || this.generation != generation) return null
    if (readyLinks().isNotEmpty() && job.isActive) {
      upgradeState = UpgradeConnectionState.Active
      return null
    }
    val entries = markClosed()
    return { finishClose(entries) }
  }

  @Synchronized
  internal fun registerCandidate(
    link: RecordLink,
    cipher: LinkCipher,
    generation: Long,
    medium: LinkMedium,
    lease: AutoCloseable?,
  ): AttachedLink? {
    if (closed || !job.isActive || this.generation != generation ||
      upgradeState !in setOf(UpgradeConnectionState.Armed, UpgradeConnectionState.Suspended)
    ) return null
    return AttachedLink(link, cipher).also {
      it.state = LinkState.Attaching
      registerRoute(it, generation, medium, LinkCarrier.TCP_RECORD, lease)
    }
  }

  internal fun promoteCandidate(entry: AttachedLink, original: AttachedLink, generation: Long): Boolean {
    synchronized(this) {
      if (!isLive() || !isAttached(entry) || entry.state != LinkState.Attaching || this.generation != generation) {
        return false
      }
      entry.state = LinkState.Ready
      entry.lastInbound = clock()
      entry.lastOutbound = entry.lastInbound
      if (isAttached(original)) original.state = LinkState.Draining
      upgradeState = UpgradeConnectionState.Active
      publishRoutes()
    }
    return true
  }

  internal fun activatePromotedLink(entry: AttachedLink, original: AttachedLink) {
    if (isAttached(entry)) startRecordLoops(entry)
    drainIfIdle(original)
  }

  internal fun abandonCandidate(entry: AttachedLink) = detach(entry)

  internal fun dropPlatformRoutes() {
    attached.value.filter { it.route.interfaceLease is PlatformUpgradeLease }.forEach { detach(it) }
  }

  internal fun readyRouteCount(): Int = readyLinks().size

  internal fun upgradeRoutes(): List<AttachedLink> = readyLinks()

  @Synchronized
  internal fun retainUpgradeLease(lease: AutoCloseable?) {
    if (lease != null) leases[lease] = (leases[lease] ?: 0) + 1
  }

  internal fun supportsUpgradeControl(entry: AttachedLink): Boolean =
    entry in attached.value && entry.state == LinkState.Ready && upgradeCoordinator != null

  fun hasLink(label: String): Boolean = pickLink(label) != null

  /** Suspends until the session closed for any reason. */
  suspend fun awaitClosed() = closedSignal.await()

  /** Milliseconds since any link last received a record; [Long.MAX_VALUE] without links. */
  fun idleMillis(): Long = attached.value.minOfOrNull { clock() - it.lastInbound } ?: Long.MAX_VALUE

  /** Tries attached links in preference order within [timeoutMillis]. */
  suspend fun probe(timeoutMillis: Long): Boolean = withTimeoutOrNull(timeoutMillis) {
    val candidates = readyLinks()
    val started = System.nanoTime()
    for ((index, entry) in candidates.withIndex()) {
      if (!isAttached(entry)) continue
      val elapsed = (System.nanoTime() - started) / NANOS_PER_MILLI
      val remaining = (timeoutMillis - elapsed).coerceAtLeast(1)
      val attempt = (remaining / (candidates.size - index)).coerceAtLeast(1)
      if (probeOn(entry, attempt) && isAttached(entry)) return@withTimeoutOrNull true
      detach(entry, failedProbe = true)
    }
    false
  } ?: false

  private suspend fun probeOn(entry: AttachedLink, timeoutMillis: Long): Boolean =
    withTimeoutOrNull(timeoutMillis) {
      try {
        openOn(entry).use { exchange ->
          exchange.sendControl(codec.pingFrame(clock()))
          codec.isPing(exchange.receive(timeoutMillis))
        }
      } catch (cancelled: CancellationException) {
        throw cancelled
      } catch (_: Exception) {
        false
      }
    } ?: false

  /** Drops every link with [label], e.g. when the Wi-Fi network changed. */
  fun closeLink(label: String) {
    upgradeCoordinator?.explicitClose(label)
    attached.value.filter { it.link.label == label }.forEach {
      it.reason = it.reason ?: "closed locally"
      detach(it)
    }
  }

  /** Opens an exchange on [label] when given, otherwise on the fastest link. */
  fun open(label: String? = null): Exchange<F> {
    val entry = pickLink(label) ?: throw ExchangeException(
      TransportErrorCode.ERROR_CONNECTION_REFUSED,
      if (label == null) "No link is up" else "Link $label is not up",
    )
    return openOn(entry)
  }

  private fun openOn(entry: AttachedLink): Exchange<F> = synchronized(this) {
    if (!isAttached(entry) || entry.state != LinkState.Ready) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${entry.link.label} is not up")
    }
    val id = nextId.getAndAdd(2)
    Exchange(id, this, entry).also { local[id] = it }
  }

  /** Sends a stream-0 notification on the fastest link; false when no link is up. */
  suspend fun notify(frame: F): Boolean {
    val entry = pickLink(null) ?: return false
    return try {
      entry.enqueue(OutboundItem.Frame(0, frame), readyOnly = true)
      true
    } catch (_: ClosedSendChannelException) {
      false
    }
  }

  internal fun release(exchange: Exchange<F>) {
    local.remove(exchange.id, exchange)
    remote.remove(exchange.id, exchange)
    drainIfIdle(exchange.link)
  }

  internal fun pickLink(label: String?): AttachedLink? =
    readyLinks().firstOrNull { label == null || it.link.label == label }

  internal fun isAttached(entry: AttachedLink): Boolean = entry in attached.value

  internal fun sendPipeControl(entry: AttachedLink, record: OutboundRecord) {
    if (!entry.tryControl(record) && isAttached(entry)) {
      entry.reason = entry.reason ?: "control queue unavailable"
      detach(entry)
    }
  }

  internal fun queueUpgrade(entry: AttachedLink, bytes: ByteArray): CompletableDeferred<Unit> {
    val written = CompletableDeferred<Unit>(entry.done)
    if (!entry.tryControl(UpgradeWrite(bytes, written))) {
      written.cancel()
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Upgrade control queue unavailable")
    }
    return written
  }

  private suspend fun nextOutbound(entry: AttachedLink): OutboundItem<F>? =
    entry.controlOutbound.tryReceive().getOrNull() ?: select {
      entry.controlOutbound.onReceiveCatching { it.getOrNull() ?: entry.outbound.receiveCatching().getOrNull() }
      entry.outbound.onReceiveCatching { it.getOrNull() ?: entry.controlOutbound.receiveCatching().getOrNull() }
    }

  private suspend fun writeLoop(entry: AttachedLink) {
    try {
      while (true) {
        val queued = nextOutbound(entry) ?: break
        val item = if (queued is CountedWrite) queued.item else queued
        val outbound = when (item) {
          is OutboundItem.Frame -> OutboundRecord(item.streamId, codec.encodeFrame(item.frame))
          is OutboundRecord -> item
          is UpgradeWrite -> OutboundRecord(0, item.bytes, RecordCodec.UPGRADE_FLAGS)
          is CountedWrite -> error("Nested write")
        }
        val records = entry.cipher.seal(outbound.streamId, outbound.payload, outbound.flags)
        for (record in records) entry.link.send(record)
        entry.lastOutbound = clock()
        if (item is UpgradeWrite) item.written.complete(Unit)
        (queued as? CountedWrite)?.finish()
      }
    } catch (cancelled: CancellationException) {
      throw cancelled
    } catch (error: Throwable) {
      // A failed write means the link is gone; the reader observes the same and detaches.
      entry.reason = entry.reason ?: "write: ${error.javaClass.simpleName}: ${error.message}"
    } finally {
      detach(entry)
    }
  }

  private suspend fun readLoop(entry: AttachedLink) {
    try {
      while (scope.isActive) {
        val record = entry.link.receive() ?: run {
          entry.reason = entry.reason ?: "peer closed"
          null
        } ?: break
        val limit = if (entry.upgradeControl || upgradeCoordinator != null) {
          upgrade?.reassemblyLimit(entry.cipher, entry.upgradeControl)
        } else {
          null
        }
        val inbound = entry.cipher.openRecord(record, limit) ?: continue
        entry.lastInbound = clock()
        dispatchRecord(entry, inbound)
      }
    } catch (cancelled: CancellationException) {
      throw cancelled
    } catch (error: Throwable) {
      // Authentication, replay and framing failures all end the link; other links continue.
      entry.reason = entry.reason ?: "read: ${error.javaClass.simpleName}: ${error.message}"
    } finally {
      detach(entry)
    }
  }

  private suspend fun dispatchRecord(entry: AttachedLink, inbound: InboundRecord) {
    when {
      inbound.isUpgrade -> dispatchUpgrade(entry, inbound.plaintext)

      inbound.isPipe -> {
        if (!supportsPipes) {
          throw RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Unexpected pipe record")
        }
        pipes.onFrame(entry, inbound.streamId, inbound.plaintext)
      }

      else -> dispatch(entry, inbound)
    }
  }

  private suspend fun dispatchUpgrade(entry: AttachedLink, plaintext: ByteArray) {
    val control = checkNotNull(upgrade)
    val coordinator = upgradeCoordinator
    if (coordinator != null && (plaintext.size < 2 || plaintext[1].toInt() != UpgradeOpcode.CAPS.wireCode)) {
      coordinator.receive(entry, plaintext)
      return
    }
    if (!entry.upgradeControl) mismatch("CAPS on the wrong link")
    val matched = control.allowsTickets()
    val response = try {
      control.receive(plaintext, entry.cipher)
    } catch (error: InvalidUpgradeTerminal) {
      runCatching { control.log(checkNotNull(error.message)) }
      return
    }
    response?.let { reply ->
      entry.enqueue(OutboundRecord(0, reply, RecordCodec.UPGRADE_FLAGS), control = true)
    }
    if (!matched && control.allowsTickets()) control.onProfileAccepted()
  }

  private suspend fun dispatch(entry: AttachedLink, inbound: InboundRecord) {
    val id = inbound.streamId
    if (id == 0 && entry.state != LinkState.Ready) return
    val frame = codec.decodeFrame(inbound.plaintext)
    if (id == 0) {
      if (!codec.isPing(frame)) {
        try {
          onNotification(frame)
        } catch (error: CancellationException) {
          throw error
        } catch (_: Exception) {
          // An application notification handler cannot tear down the authenticated link.
        }
      }
      return
    }
    val mine = (id % 2 == 1) == session.initiator
    if (mine) {
      val exchange = local[id]
      if (exchange != null && exchange.link !== entry) mismatch("Reply on another link")
      exchange?.deliver(frame)
      return
    }
    remote[id]?.let {
      if (it.link !== entry) mismatch("Exchange on another link")
      it.deliver(frame)
      return
    }
    var existing: Exchange<F>? = null
    var draining = false
    val exchange = synchronized(this) {
      val current = remote[id]
      if (current != null) {
        existing = current
        null
      } else if (entry.state != LinkState.Ready) {
        draining = entry.state == LinkState.Draining
        null
      } else if (id <= entry.highestRemoteId) {
        null
      } else {
        entry.highestRemoteId = id
        val created = Exchange(id, this, entry)
        val raced = remote.putIfAbsent(id, created)
        if (raced != null) {
          existing = raced
          null
        } else {
          created
        }
      }
    }
    if (existing != null) {
      if (existing.link !== entry) mismatch("Exchange on another link")
      existing.deliver(frame)
      return
    }
    if (draining) {
      sendDrainingReset(entry, id)
      return
    }
    if (exchange == null) return
    scope.launch {
      try {
        responder.serve(exchange, frame)
      } catch (cancelled: CancellationException) {
        throw cancelled
      } catch (error: ExchangeException) {
        exchange.fail(error.code, error.message ?: "Exchange failed")
      } catch (error: Throwable) {
        exchange.fail(TransportErrorCode.ERROR_INTERNAL, error.message ?: "Exchange failed")
      } finally {
        exchange.close()
      }
    }
  }

  private suspend fun sendDrainingReset(entry: AttachedLink, id: Int) {
    val reset = codec.resetFrame(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link is draining")
    entry.enqueue(OutboundItem.Frame(id, reset), control = true)
  }

  internal fun drainIfIdle(entry: AttachedLink) {
    synchronized(this) {
      if (entry.state != LinkState.Draining || entry.hasPendingWrites() ||
        local.values.any { it.link === entry } || remote.values.any { it.link === entry } || pipes.hasPipes(entry)
      ) return
      entry.state = LinkState.Closed
    }
    detach(entry)
  }

  private fun detach(entry: AttachedLink) = detach(entry, failedProbe = false)

  private fun detach(entry: AttachedLink, failedProbe: Boolean) {
    val remaining = synchronized(this) {
      if (entry !in attached.value) return
      if (failedProbe) {
        if (entry.state != LinkState.Ready || readyLinks().none { it !== entry }) return
        entry.reason = entry.reason ?: "probe failed"
      }
      entry.state = LinkState.Closed
      attached.value = attached.value - entry
      val empty = readyLinks().isEmpty()
      if (empty && upgradeState == UpgradeConnectionState.Armed) upgradeState = UpgradeConnectionState.Suspended
      publishRoutes()
      empty
    }
    entry.controlOutbound.close()
    entry.outbound.close()
    runCatching { entry.link.close() }
    runCatching { onLinkClosed(entry.link.label, entry.reason ?: "unknown") }
    val lost = ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${entry.link.label} closed")
    pipes.onLinkDetached(entry, lost)
    (local.values + remote.values).filter { it.link === entry }.forEach {
      it.abort(lost)
      release(it)
    }
    entry.done.children.forEach { it.cancel() }
    entry.done.complete()
    releaseLease(entry.route.interfaceLease)
    upgradeCoordinator?.linkLost(entry)
    if (remaining) closeIfEmpty()
  }

  internal fun releaseLease(lease: AutoCloseable?) {
    if (lease == null) return
    val last = synchronized(this) {
      val count = leases.getValue(lease)
      if (count == 1) leases.remove(lease) else leases[lease] = count - 1
      count == 1
    }
    if (last) runCatching { lease.close() }
  }

  private fun closeIfEmpty() {
    val entries = synchronized(this) {
      if (closed || readyLinks().isNotEmpty() || upgradeState == UpgradeConnectionState.Suspended) return
      markClosed()
    }
    finishClose(entries)
  }

  private suspend fun keepalive() {
    val tick = (keepaliveMillis / 2).coerceAtLeast(MIN_TICK_MILLIS)
    while (scope.isActive) {
      delay(tick)
      val now = clock()
      for (entry in attached.value) {
        if (entry.state == LinkState.Attaching) continue
        if (now - entry.lastInbound >= halfOpenMillis) {
          entry.reason = entry.reason ?: "half-open ${now - entry.lastInbound} ms"
          runCatching { entry.link.close() }
          detach(entry)
        } else if (entry.state == LinkState.Ready && now - entry.lastOutbound >= keepaliveMillis) {
          val ping = OutboundItem.Frame(0, codec.pingFrame(now))
          if (entry.tryControl(ping)) entry.lastOutbound = now
        }
      }
    }
  }

  override fun close() {
    sealClose()?.invoke()
  }

  internal fun sealClose(): (() -> Unit)? {
    val entries = synchronized(this) {
      if (closed) return null
      markClosed()
    }
    return { finishClose(entries) }
  }

  private fun markClosed(): List<AttachedLink> {
    closed = true
    upgradeState = UpgradeConnectionState.Closed
    return attached.value.also {
      attached.value = emptyList()
      labels.value = emptyList()
    }
  }

  private fun finishClose(entries: List<AttachedLink>) {
    val lost = ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Session closed")
    upgradeResolver?.remove(this)
    upgradeCoordinator?.closed()
    pipes.closeAll(lost)
    entries.forEach { entry ->
      entry.state = LinkState.Closed
      entry.controlOutbound.close()
      entry.outbound.close()
      runCatching { entry.link.close() }
      entry.done.children.forEach { it.cancel() }
      entry.done.complete()
      releaseLease(entry.route.interfaceLease)
    }
    (local.values + remote.values).forEach { it.abort(lost) }
    local.clear()
    remote.clear()
    scope.cancel()
    closedSignal.complete(Unit)
    onClosed(this)
  }

  companion object {
    const val DEFAULT_KEEPALIVE_MILLIS = 8_000L
    const val DEFAULT_HALF_OPEN_MILLIS = 25_000L
    private const val NANOS_PER_MILLI = 1_000_000L
    private const val CONTROL_CAPACITY = 32
    private const val OUTBOUND_CAPACITY = 32
    private const val MIN_TICK_MILLIS = 50L

    /** Lower is preferred: TCP has a few ms of latency, a BLE connection event 7.5–30 ms. */
    fun rank(label: String): Int = when (label) {
      LABEL_LAN -> 0
      LABEL_P2P -> 1
      else -> 2
    }

    const val LABEL_BLE = "ble"
    const val LABEL_LAN = "lan"
    const val LABEL_P2P = "p2p"

    /** Key-derivation label shared by every TCP link; the display label may be lan or p2p. */
    const val LABEL_TCP = "tcp"
  }
}
