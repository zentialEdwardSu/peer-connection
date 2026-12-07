package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportCrypto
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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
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
class Exchange<F : Any> private constructor(
  val id: Int,
  private val owner: PeerConnection<F>,
  internal val recordLink: PeerConnection<F>.AttachedLink?,
  private val quic: QuicExchange<F>?,
) : AutoCloseable {
  internal constructor(id: Int, owner: PeerConnection<F>, link: PeerConnection<F>.AttachedLink) :
    this(id, owner, link, null)

  internal constructor(id: Int, owner: PeerConnection<F>, quic: QuicExchange<F>) :
    this(id, owner, null, quic)

  internal val link: PeerConnection<F>.AttachedLink get() = checkNotNull(recordLink)
  private class RecordDelivery<F>(val frame: F, val retained: AutoCloseable?) : AutoCloseable {
    override fun close() { retained?.close() }
  }

  private val inbound = if (quic == null) {
    Channel<RecordDelivery<F>>(INBOUND_CAPACITY, onUndeliveredElement = RecordDelivery<F>::close)
  } else null

  private val recordClosed = CompletableDeferred<ExchangeException>()

  val linkLabel: String get() = quic?.label ?: link.link.label

  /** Largest `StreamData.data` chunk that fits one message on this exchange's link. */
  val maxChunkBytes: Int
    get() = quic?.maxChunkBytes ?: if (owner.mixedBudget()) streamChunkLimit(owner.recordFrameLimit(link))
    else (link.cipher.maxFrameBytes - CHUNK_OVERHEAD).coerceIn(MIN_CHUNK, MAX_CHUNK)

  suspend fun send(frame: F) {
    if (quic != null) return quic.send(frame)
    try {
      owner.queueRecordFrame(link, id, frame, this, false, recordClosed)
    } catch (error: ClosedSendChannelException) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${link.link.label} closed", error)
    }
  }

  internal suspend fun sendControl(frame: F) {
    if (quic != null) return quic.send(frame)
    try {
      owner.queueRecordFrame(link, id, frame, this, true, recordClosed)
    } catch (error: ClosedSendChannelException) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${link.link.label} closed", error)
    }
  }

  /** Next frame of this exchange; a peer protocol error or stream reset is thrown. */
  suspend fun receive(timeoutMillis: Long = DEFAULT_TIMEOUT_MILLIS): F {
    val frame = quic?.receive(timeoutMillis) ?: receiveRecord(timeoutMillis)
    val error = owner.codec.extractError(frame) ?: owner.codec.extractReset(frame)
    if (error != null) throw ExchangeException(error.code, error.message)
    return frame
  }

  private suspend fun receiveRecord(timeoutMillis: Long): F {
    val result = withTimeoutOrNull(timeoutMillis) { checkNotNull(inbound).receiveCatching() }
      ?: throw ExchangeException(TransportErrorCode.ERROR_STALLED, "No reply within $timeoutMillis ms")
    return result.getOrNull()?.use { it.frame } ?: throw ExchangeException(
      TransportErrorCode.ERROR_CONNECTION_REFUSED,
      "Link ${link.link.label} closed",
      result.exceptionOrNull(),
    )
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

  internal suspend fun deliver(frame: F) = deliver(frame, 0)

  internal suspend fun deliver(frame: F, bytes: Int) {
    val retained = try {
      owner.awaitRecordFrame(false, bytes, this, recordClosed)
    } catch (error: ExchangeException) {
      abort(error)
      owner.release(this)
      return
    }
    val delivery = RecordDelivery(frame, retained)
    try {
      checkNotNull(inbound).send(delivery)
    } catch (error: Throwable) {
      delivery.close()
      if (error !is ClosedSendChannelException) throw error
    }
  }

  private fun closeInbound(cause: Throwable?) {
    val input = checkNotNull(inbound)
    val error = ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Record exchange closed", cause)
    recordClosed.complete(error)
    input.close(cause)
    if (owner.mixedBudget()) while (true) (input.tryReceive().getOrNull() ?: break).close()
  }

  internal fun abort(cause: Throwable?) {
    if (quic != null) {
      quic.abort(cause ?: ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link closed"))
    } else {
      closeInbound(cause)
    }
  }

  override fun close() {
    if (quic != null) return quic.close()
    closeInbound(null)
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

  private val quicBudget = QuicBudget(session.capabilities.maxStreams, session.capabilities.maxInflightBytes)
  private val quicLinks = MutableStateFlow<List<QuicSessionLink<F>>>(emptyList())
  private class QuicAdmission<F : Any>(val candidate: QuicSessionLink<F>, val grant: QuicAuthorization) {
    var consumed = false
  }

  private var quicAdmission: QuicAdmission<F>? = null
  private var revokedQuicGeneration: Long? = null
  private val quicAttempts = mutableSetOf<List<Byte>>()
  private val quicLocal = ConcurrentHashMap<Exchange<F>, QuicSessionLink<F>>()
  private val quicRemote = ConcurrentHashMap<Exchange<F>, QuicSessionLink<F>>()
  private val recordSlots = ConcurrentHashMap<Exchange<F>, AutoCloseable>()
  private val quicPipeHandler = resolvePipeHandler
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
    return pickQuic(label)?.openPipe(name) ?: pipes.openPipe(name, label)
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

    internal suspend fun enqueueRetainedRecord(
      item: OutboundRecord,
      control: Boolean,
      retained: AutoCloseable,
      readyOnly: Boolean = false,
      failure: CompletableDeferred<ExchangeException>? = null,
    ) {
      if (!beginWrite(readyOnly)) {
        retained.close()
        throw ClosedSendChannelException("Link closed")
      }
      val pending = CountedWrite<F>(item) {
        retained.close()
        endWrite()
      }
      val queue = if (control) controlOutbound else outbound
      if (failure == null) {
        queue.send(pending)
      } else {
        // Register the queue first so its undelivered handler owns cancellation of a waiting send.
        select<Unit> {
          queue.onSend(pending) {}
          failure.onAwait {
            pending.finish()
            throw it
          }
        }
      }
    }

    internal suspend fun enqueuePipe(item: OutboundRecord, failure: CompletableDeferred<ExchangeException>) =
      enqueuePipe(item, failure, null)

    internal suspend fun enqueuePipe(
      item: OutboundRecord,
      failure: CompletableDeferred<ExchangeException>,
      retained: AutoCloseable?,
    ) {
      if (!beginWrite()) {
        retained?.close()
        throw ClosedSendChannelException("Link closed")
      }
      val pending = CountedWrite(item) {
        retained?.close()
        endWrite()
      }
      try {
        select<Unit> {
          failure.onAwait { throw it }
          outbound.onSend(pending) {}
        }
      } catch (error: Exception) {
        pending.finish()
        throw error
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
    if (closed) {
      labels.value = emptyList()
      return
    }
    labels.value = (readyLinks().map { it.route } + readyQuic().map { it.route })
      .sortedWith(compareByDescending<LinkRoute> { it.generation }.thenBy { rank(it.linkLabel) }
        .thenBy { it.instanceId })
      .map { it.linkLabel }
  }

  @Synchronized
  internal fun nextUpgradeGeneration(): Long {
    generation = Math.incrementExact(generation)
    return generation
  }

  @Synchronized
  internal fun armUpgrade(): Boolean {
    if (closed || !hasReadyRoute()) return false
    upgradeState = UpgradeConnectionState.Armed
    return true
  }

  @Synchronized
  internal fun disarmUpgrade(generation: Long): (() -> Unit)? {
    if (closed || this.generation != generation) return null
    revokedQuicGeneration = generation
    val revoked = quicAdmission?.candidate
    quicAdmission = null
    if (hasReadyRoute() && job.isActive) {
      upgradeState = UpgradeConnectionState.Active
      return revoked?.let { { loseQuic(it, ExchangeException(TransportErrorCode.ERROR_CANCELLED, "Grant revoked")) } }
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
    quicLinks.value.filter { it.route.interfaceLease is PlatformUpgradeLease }.forEach { loseQuic(it, null) }
    attached.value.filter { it.route.interfaceLease is PlatformUpgradeLease }.forEach { detach(it) }
  }

  internal fun readyRouteCount(): Int = readyLinks().size + readyQuic().size

  internal fun upgradeRoutes(): List<AttachedLink> = readyLinks()

  @Synchronized
  internal fun retainUpgradeLease(lease: AutoCloseable?) {
    if (lease != null) leases[lease] = (leases[lease] ?: 0) + 1
  }

  internal fun supportsUpgradeControl(entry: AttachedLink): Boolean =
    entry in attached.value && entry.state == LinkState.Ready && upgradeCoordinator != null

  fun hasLink(label: String): Boolean = pickQuic(label) != null || pickLink(label) != null

  /** Suspends until the session closed for any reason. */
  suspend fun awaitClosed() = closedSignal.await()

  /** Milliseconds since any link last received a record; [Long.MAX_VALUE] without links. */
  fun idleMillis(): Long = minOf(
    attached.value.minOfOrNull { clock() - it.lastInbound } ?: Long.MAX_VALUE,
    readyQuic().minOfOrNull { (System.nanoTime() - it.lastInbound) / NANOS_PER_MILLI } ?: Long.MAX_VALUE,
  )

  /** Tries attached links in preference order within [timeoutMillis]. */
  suspend fun probe(timeoutMillis: Long): Boolean = withTimeoutOrNull(timeoutMillis) {
    val candidate = pickQuic(null)
    if (candidate != null) {
      val quicTimeout = if (readyLinks().isEmpty()) timeoutMillis else (timeoutMillis / 2).coerceAtLeast(1)
      if (candidate.probe(quicTimeout)) return@withTimeoutOrNull true
      if (readyLinks().isNotEmpty()) loseQuic(candidate, ExchangeException(
        TransportErrorCode.ERROR_STALLED, "QUIC path probe failed",
      ))
    }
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
    quicLinks.value.filter { it.route.linkLabel == label }.forEach { loseQuic(it, null) }
    upgradeCoordinator?.explicitClose(label)
    attached.value.filter { it.link.label == label }.forEach {
      it.reason = it.reason ?: "closed locally"
      detach(it)
    }
  }

  /** Opens an exchange on [label] when given, otherwise on the fastest link. */
  fun open(label: String? = null): Exchange<F> = synchronized(this) {
    pickQuic(label)?.let { return openQuic(it) }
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
    val id = allocateExchangeId()
    val slot = reserveRecordStream()
    Exchange(id, this, entry).also {
      if (slot != null) recordSlots[it] = slot
      local[id] = it
    }
  }

  /** Sends a stream-0 notification on the fastest link; false when no link is up. */
  suspend fun notify(frame: F): Boolean {
    pickQuic(null)?.let { return it.notify(frame) }
    val entry = pickLink(null) ?: return false
    return try {
      if (mixedBudget()) {
        val payload = codec.encodeFrame(frame)
        if (payload.size > recordFrameLimit(entry)) return false
        val retained = quicBudget.buffer(true, recordCharge(entry, payload.size), entry, "record")
        entry.enqueueRetainedRecord(OutboundRecord(0, payload), false, retained, readyOnly = true)
      } else {
        entry.enqueue(OutboundItem.Frame(0, frame), readyOnly = true)
      }
      true
    } catch (_: ClosedSendChannelException) {
      false
    } catch (_: ExchangeException) {
      false
    }
  }

  internal fun release(exchange: Exchange<F>) {
    local.remove(exchange.id, exchange)
    remote.remove(exchange.id, exchange)
    recordSlots.remove(exchange)?.close()
    drainIfIdle(exchange.link)
  }

  private fun allocateExchangeId(): Int {
    val id = nextId.get()
    if (id <= 0) quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "Exchange IDs exhausted")
    nextId.set(if (id > Int.MAX_VALUE - 2) 0 else id + 2)
    return id
  }

  private fun readyQuic(): List<QuicSessionLink<F>> = quicLinks.value.filter { it.state == LinkState.Ready }

  private fun hasReadyRoute(): Boolean = readyLinks().isNotEmpty() || readyQuic().isNotEmpty()

  private fun pickQuic(label: String?): QuicSessionLink<F>? {
    val record = pickLink(label)
    val quic = readyQuic().filter { label == null || it.route.linkLabel == label }
      .maxByOrNull { it.route.generation } ?: return null
    return quic.takeIf { record == null || quic.route.generation >= record.route.generation }
  }

  @Synchronized
  internal fun nextQuicRoute(
    generation: Long,
    label: String,
    medium: LinkMedium,
    lease: AutoCloseable?,
  ): LinkRoute {
    if (!isLive() || this.generation != generation) quicAuthenticationFailed()
    routeOrder = Math.incrementExact(routeOrder)
    return LinkRoute(routeOrder, generation, label, medium, LinkCarrier.QUIC, lease)
  }

  /** Called with the frozen flights and one-shot grant from the authenticated upgrade control path. */
  internal suspend fun attachQuic(
    link: MultiplexedLink,
    grant: QuicAuthorization,
    original: AttachedLink? = null,
    random: (Int) -> ByteArray = TransportCrypto::randomBytes,
  ) {
    val candidate = QuicSessionLink(this, link, grant, quicBudget, quicPipeHandler)
    val admission = QuicAdmission(candidate, grant)
    var installed = false
    try {
      synchronized(this) {
        if (!isLive() || session.capabilities.features and FEATURE_LINK_UPGRADE == 0 ||
          grant.transcript.session !== session || link.route.generation != generation ||
          grant.generation != generation || revokedQuicGeneration == generation ||
          link.route.carrier != LinkCarrier.QUIC ||
          upgradeState !in setOf(UpgradeConnectionState.Armed, UpgradeConnectionState.Suspended)
        ) quicAuthenticationFailed()
        if (quicLinks.value.any { it.route.instanceId == link.route.instanceId || it.state == LinkState.Attaching } ||
          quicAttempts.size >= 256 || !quicAttempts.add(grant.transcript.id.toList())
        ) quicAuthenticationFailed()
        grant.claim()
        retainUpgradeLease(link.route.interfaceLease)
        quicAdmission = admission
        quicLinks.value = quicLinks.value + candidate
        installed = true
      }
      candidate.attach(random) { consume ->
        synchronized(this) {
          checkQuicCurrent(admission)
          if (consume) {
            grant.consume()
            admission.consumed = true
          }
        }
      }
      synchronized(this) {
        checkQuicCurrent(admission)
        if (!admission.consumed) quicAuthenticationFailed()
        quicAdmission = null
        candidate.publish()
        if (original != null && isAttached(original)) original.state = LinkState.Draining
        upgradeState = UpgradeConnectionState.Active
        publishRoutes()
      }
      original?.let(::drainIfIdle)
    } catch (error: Throwable) {
      if (installed) loseQuic(candidate, error) else candidate.close(error)
      throw error
    }
  }

  /** The connection monitor guards the admission through consumption, revocation and publication. */
  private fun checkQuicCurrent(admission: QuicAdmission<F>) {
    if (!isLive() || quicAdmission !== admission || admission.grant.generation != generation ||
      admission.grant.timeoutMillis() <= 0 ||
      upgradeState !in setOf(UpgradeConnectionState.Armed, UpgradeConnectionState.Suspended)
    ) quicAuthenticationFailed()
  }

  internal fun loseQuic(candidate: QuicSessionLink<F>, error: Throwable?) {
    synchronized(this) {
      if (candidate !in quicLinks.value) return
      quicLinks.value = quicLinks.value - candidate
      if (quicAdmission?.candidate === candidate) quicAdmission = null
      if (!hasReadyRoute() && upgradeState == UpgradeConnectionState.Armed) {
        upgradeState = UpgradeConnectionState.Suspended
      }
      publishRoutes()
    }
    val lost = ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC link closed", error)
    val affected = (quicLocal.entries + quicRemote.entries).filter { it.value === candidate }
    affected.forEach { it.key.abort(lost) }
    candidate.close(error)
    releaseLease(candidate.route.interfaceLease)
    runCatching { onLinkClosed(candidate.route.linkLabel, error?.message ?: "QUIC link closed") }
    closeIfEmpty()
  }

  private fun openQuic(link: QuicSessionLink<F>): Exchange<F> {
    val id = allocateExchangeId()
    val reserved = quicBudget.stream()
    lateinit var exchange: Exchange<F>
    val backend = QuicExchange(link, id, reserved, link.scope) { quicLocal.remove(exchange, link) }
    exchange = Exchange(id, this, backend)
    quicLocal[exchange] = link
    backend.startReading()
    return exchange
  }

  internal suspend fun serveQuic(
    link: QuicSessionLink<F>,
    id: Int,
    stream: TransportStream,
    reader: QuicReader,
    reserved: AutoCloseable,
  ) {
    lateinit var exchange: Exchange<F>
    val backend = QuicExchange(link, id, reserved, link.scope, stream, reader) {
      remote.remove(id, exchange)
      quicRemote.remove(exchange, link)
    }
    exchange = Exchange(id, this, backend)
    synchronized(this) {
      if (link !in quicLinks.value || link.state != LinkState.Ready) {
        quicFailure(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC link unavailable")
      }
      if (remote.putIfAbsent(id, exchange) != null) quicMismatch("Active exchange ID conflict")
      quicRemote[exchange] = link
      backend.startReading()
    }
    try {
      val first = backend.first() ?: return
      serveExchange(exchange, first, responder)
    } catch (error: Throwable) {
      backend.abort(error)
      throw error
    } finally {
      exchange.close()
      backend.awaitClosed()
    }
  }

  internal suspend fun deliverQuicNotification(frame: F) {
    try {
      onNotification(frame)
    } catch (cancelled: CancellationException) {
      throw cancelled
    } catch (_: Exception) {
      // The application callback does not own the control stream.
    }
  }

  internal fun quicUsage(): Pair<Int, Long> = quicBudget.usage()

  internal fun quicControlUsage(): Long = quicBudget.controlUsage()

  internal fun quicIdentifyingCount(): Int = quicLinks.value.sumOf { it.identifyingCount() }

  internal fun quicStreamCount(): Int = quicLinks.value.sumOf { it.streamCount() }

  internal fun mixedBudget(): Boolean = session.capabilities.features and FEATURE_LINK_UPGRADE != 0

  internal fun reserveRecordPipe(outbound: Boolean, size: Int, flow: Any): AutoCloseable? =
    if (mixedBudget()) quicBudget.buffer(outbound, size, flow, "record") else null

  internal suspend fun awaitRecordPipe(
    size: Int, flow: Any, failure: CompletableDeferred<ExchangeException>,
  ): AutoCloseable? = if (mixedBudget()) quicBudget.awaitBuffer(true, size, flow, "record", failure) else null

  private fun recordCharge(link: AttachedLink, payloadSize: Int): Int {
    val fragments = ((payloadSize.toLong() + 16) / link.cipher.maxFragmentBody) + 1
    return (2L * payloadSize + 16 + 64 * fragments).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
  }

  internal fun recordFrameLimit(link: AttachedLink): Int {
    var low = 0
    var high = minOf(link.cipher.maxFrameBytes, quicBudget.flowLimit(true))
    while (low < high) {
      val size = low + (high - low + 1) / 2
      if (recordCharge(link, size) <= quicBudget.flowLimit(true)) low = size else high = size - 1
    }
    return low
  }

  internal suspend fun awaitRecordFrame(
    outbound: Boolean, bytes: Int, flow: Any, failure: CompletableDeferred<ExchangeException>,
  ): AutoCloseable? = if (mixedBudget()) quicBudget.awaitBuffer(outbound, bytes, flow, "record", failure) else null

  internal suspend fun queueRecordFrame(
    link: AttachedLink, id: Int, frame: F, flow: Any, control: Boolean, failure: CompletableDeferred<ExchangeException>,
  ) {
    if (!mixedBudget()) {
      link.enqueue(OutboundItem.Frame(id, frame), control)
      return
    }
    val frameLimit = recordFrameLimit(link)
    if (recordCharge(link, frameLimit) > quicBudget.flowLimit(true)) {
      quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "No Record frame budget")
    }
    // The codec has no sizing call. Admit one legal frame before encoding, then keep its actual charge.
    val retained = quicBudget.awaitReservation(true, recordCharge(link, frameLimit), flow, "record", failure)
    val item = try {
      currentCoroutineContext().ensureActive()
      if (failure.isCompleted) throw failure.await()
      val payload = codec.encodeFrame(frame)
      if (payload.size > link.cipher.maxFrameBytes) {
        quicFailure(TransportErrorCode.ERROR_MESSAGE_TOO_LARGE, "Record frame exceeds link capacity")
      }
      if (payload.size > frameLimit) {
        quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "Record frame exceeds stream budget")
      }
      currentCoroutineContext().ensureActive()
      if (failure.isCompleted) throw failure.await()
      retained.shrinkTo(recordCharge(link, payload.size))
      OutboundRecord(id, payload)
    } catch (error: Throwable) {
      retained.close()
      throw error
    }
    link.enqueueRetainedRecord(item, control, retained, failure = failure)
  }

  internal fun recordPipeLimit(outbound: Boolean, legacy: Int): Int {
    if (!mixedBudget()) return legacy
    val limit = quicBudget.flowLimit(outbound)
    return minOf(legacy, ((limit - 64) / 4).coerceAtLeast(1))
  }

  internal fun budgetPeaks(): Map<String, Long> = quicBudget.peaks()

  internal fun budgetLayers(): Map<String, Long> = quicBudget.layerBytes()

  internal fun reserveRecordStream(): AutoCloseable? =
    if (session.capabilities.features and FEATURE_LINK_UPGRADE == 0) null else quicBudget.stream()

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
        try {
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
        } finally {
          (queued as? CountedWrite)?.finish()
        }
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
      if (exchange != null && exchange.recordLink !== entry) mismatch("Reply on another link")
      exchange?.deliver(frame, inbound.plaintext.size)
      return
    }
    remote[id]?.let {
      if (it.recordLink !== entry) mismatch("Exchange on another link")
      it.deliver(frame, inbound.plaintext.size)
      return
    }
    var existing: Exchange<F>? = null
    var draining = false
    var exhausted = false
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
        val slot = try {
          reserveRecordStream()
        } catch (_: ExchangeException) {
          exhausted = true
          return@synchronized null
        }
        val created = Exchange(id, this, entry)
        val raced = remote.putIfAbsent(id, created)
        if (raced != null) {
          slot?.close()
          existing = raced
          null
        } else {
          if (slot != null) recordSlots[created] = slot
          created
        }
      }
    }
    if (existing != null) {
      if (existing.recordLink !== entry) mismatch("Exchange on another link")
      existing.deliver(frame, inbound.plaintext.size)
      return
    }
    if (draining) {
      sendDrainingReset(entry, id)
      return
    }
    if (exhausted) {
      val reset = codec.resetFrame(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "Session stream quota exhausted")
      entry.enqueue(OutboundItem.Frame(id, reset), control = true)
      return
    }
    if (exchange == null) return
    scope.launch { serveExchange(exchange, frame, responder) }
  }

  private suspend fun serveExchange(exchange: Exchange<F>, first: F, handler: ExchangeResponder<F>) {
    try {
      handler.serve(exchange, first)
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

  private suspend fun sendDrainingReset(entry: AttachedLink, id: Int) {
    val reset = codec.resetFrame(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link is draining")
    entry.enqueue(OutboundItem.Frame(id, reset), control = true)
  }

  internal fun drainIfIdle(entry: AttachedLink) {
    synchronized(this) {
      if (entry.state != LinkState.Draining || entry.hasPendingWrites() || pipes.hasPipes(entry) ||
        local.values.any { it.recordLink === entry } || remote.values.any { it.recordLink === entry }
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
        if (entry.state != LinkState.Ready || readyRouteCount() <= 1) return
        entry.reason = entry.reason ?: "probe failed"
      }
      entry.state = LinkState.Closed
      attached.value = attached.value - entry
      val empty = !hasReadyRoute()
      if (empty && upgradeState == UpgradeConnectionState.Armed) upgradeState = UpgradeConnectionState.Suspended
      publishRoutes()
      empty
    }
    entry.controlOutbound.cancel()
    entry.outbound.cancel()
    runCatching { entry.link.close() }
    runCatching { onLinkClosed(entry.link.label, entry.reason ?: "unknown") }
    val lost = ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${entry.link.label} closed")
    pipes.onLinkDetached(entry, lost)
    (local.values + remote.values).filter { it.recordLink === entry }.forEach {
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
      if (closed || hasReadyRoute() || upgradeState == UpgradeConnectionState.Suspended) return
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
    quicLinks.value.toList().forEach { loseQuic(it, lost) }
    entries.forEach { entry ->
      entry.state = LinkState.Closed
      entry.controlOutbound.cancel()
      entry.outbound.cancel()
      runCatching { entry.link.close() }
      entry.done.children.forEach { it.cancel() }
      entry.done.complete()
      releaseLease(entry.route.interfaceLease)
    }
    (local.values + remote.values).forEach { it.abort(lost) }
    local.clear()
    remote.clear()
    recordSlots.values.forEach { it.close() }
    recordSlots.clear()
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
