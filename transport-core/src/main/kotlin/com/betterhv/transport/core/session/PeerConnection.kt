package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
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
      link.outbound.send(OutboundItem.Frame(id, frame))
    } catch (error: ClosedSendChannelException) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${link.link.label} closed", error)
    }
  }

  internal suspend fun sendControl(frame: F) {
    try {
      link.controlOutbound.send(OutboundItem.Frame(id, frame))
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

  private val pipes = PipeMultiplexer(this, resolvePipeHandler)
  private var upgrade: UpgradeControl? = null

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

  val supportsPipes: Boolean get() = session.capabilities.features and FEATURE_DATA_PIPE != 0

  suspend fun openPipe(name: String, label: String? = null): DataPipe = pipes.openPipe(name, label)

  inner class AttachedLink internal constructor(val link: RecordLink, val cipher: LinkCipher) {
    internal val controlOutbound = Channel<OutboundItem<F>>(CONTROL_CAPACITY)
    internal val outbound = Channel<OutboundItem<F>>(OUTBOUND_CAPACITY)
    @Volatile internal var lastInbound = clock()
    @Volatile internal var lastOutbound = clock()
    @Volatile internal var reason: String? = null
    internal var highestRemoteId = 0
    internal var upgradeControl = false
    internal val done = Job(job)
  }

  init {
    scope.launch { keepalive() }
  }

  /** Starts reading and writing [link]. The returned job completes when the link is detached. */
  fun attach(link: RecordLink, cipher: LinkCipher): Job {
    val entry = AttachedLink(link, cipher)
    synchronized(this) {
      if (closed || !job.isActive) {
        link.close()
        entry.done.complete()
        return entry.done
      }
      upgrade?.start(cipher)?.let { caps ->
        entry.upgradeControl = true
        check(entry.controlOutbound.trySend(OutboundRecord(0, caps, RecordCodec.UPGRADE_FLAGS)).isSuccess)
      }
      attached.value = (attached.value + entry).sortedBy { rank(it.link.label) }
      labels.value = attached.value.map { it.link.label }
    }
    scope.launch { writeLoop(entry) }
    scope.launch { readLoop(entry) }
    if (entry.upgradeControl) scope.launch {
      val received = withTimeoutOrNull(TransportClient.CONTROL_TIMEOUT_MILLIS) {
        checkNotNull(upgrade).capsReceived.await()
        true
      }
      if (received != true) {
        entry.reason = "Upgrade CAPS timed out"
        detach(entry)
      }
    }
    return entry.done
  }

  fun hasLink(label: String): Boolean = attached.value.any { it.link.label == label }

  /** Suspends until the session closed for any reason. */
  suspend fun awaitClosed() = closedSignal.await()

  /** Milliseconds since any link last received a record; [Long.MAX_VALUE] without links. */
  fun idleMillis(): Long = attached.value.minOfOrNull { clock() - it.lastInbound } ?: Long.MAX_VALUE

  /** Tries attached links in preference order within [timeoutMillis]. */
  suspend fun probe(timeoutMillis: Long): Boolean = withTimeoutOrNull(timeoutMillis) {
    val candidates = attached.value
    val started = System.nanoTime()
    for ((index, entry) in candidates.withIndex()) {
      if (!isAttached(entry)) continue
      val elapsed = (System.nanoTime() - started) / NANOS_PER_MILLI
      val remaining = (timeoutMillis - elapsed).coerceAtLeast(1)
      val attempt = (remaining / (candidates.size - index)).coerceAtLeast(1)
      if (probeOn(entry, attempt) && isAttached(entry)) return@withTimeoutOrNull true
      if (attached.value.any { it !== entry }) {
        entry.reason = entry.reason ?: "probe failed"
        detach(entry)
      }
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
    if (!isAttached(entry)) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${entry.link.label} is not up")
    }
    val id = nextId.getAndAdd(2)
    Exchange(id, this, entry).also { local[id] = it }
  }

  /** Sends a stream-0 notification on the fastest link; false when no link is up. */
  suspend fun notify(frame: F): Boolean {
    val entry = pickLink(null) ?: return false
    return try {
      entry.outbound.send(OutboundItem.Frame(0, frame))
      true
    } catch (_: ClosedSendChannelException) {
      false
    }
  }

  internal fun release(exchange: Exchange<F>) {
    local.remove(exchange.id, exchange)
    remote.remove(exchange.id, exchange)
  }

  internal fun pickLink(label: String?): AttachedLink? =
    attached.value.firstOrNull { label == null || it.link.label == label }

  internal fun isAttached(entry: AttachedLink): Boolean = entry in attached.value

  internal fun sendPipeControl(entry: AttachedLink, record: OutboundRecord) {
    if (entry.controlOutbound.trySend(record).isFailure && isAttached(entry)) {
      entry.reason = entry.reason ?: "control queue unavailable"
      detach(entry)
    }
  }

  private suspend fun nextOutbound(entry: AttachedLink): OutboundItem<F>? =
    entry.controlOutbound.tryReceive().getOrNull() ?: select {
      entry.controlOutbound.onReceiveCatching { it.getOrNull() ?: entry.outbound.receiveCatching().getOrNull() }
      entry.outbound.onReceiveCatching { it.getOrNull() ?: entry.controlOutbound.receiveCatching().getOrNull() }
    }

  private suspend fun writeLoop(entry: AttachedLink) {
    try {
      while (true) {
        val item = nextOutbound(entry) ?: break
        val outbound = when (item) {
          is OutboundItem.Frame -> OutboundRecord(item.streamId, codec.encodeFrame(item.frame))
          is OutboundRecord -> item
        }
        val records = entry.cipher.seal(outbound.streamId, outbound.payload, outbound.flags)
        for (record in records) entry.link.send(record)
        entry.lastOutbound = clock()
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
        val limit = if (entry.upgradeControl) upgrade?.receiveLimit(entry.cipher) else null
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
    val matched = control.allowsTickets()
    val response = try {
      control.receive(plaintext, entry.cipher)
    } catch (error: InvalidUpgradeTerminal) {
      runCatching { control.log(checkNotNull(error.message)) }
      return
    }
    response?.let { reply ->
      entry.controlOutbound.send(OutboundRecord(0, reply, RecordCodec.UPGRADE_FLAGS))
    }
    if (!matched && control.allowsTickets()) control.onProfileAccepted()
  }

  private suspend fun dispatch(entry: AttachedLink, inbound: InboundRecord) {
    val id = inbound.streamId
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
      local[id]?.deliver(frame)
      return
    }
    remote[id]?.let {
      it.deliver(frame)
      return
    }
    var existing: Exchange<F>? = null
    val exchange = synchronized(entry) {
      val current = remote[id]
      if (current != null) {
        existing = current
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
      existing.deliver(frame)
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

  private fun detach(entry: AttachedLink) {
    val remaining = synchronized(this) {
      if (entry !in attached.value) return
      attached.value = attached.value - entry
      labels.value = attached.value.map { it.link.label }
      attached.value
    }
    entry.controlOutbound.close()
    entry.outbound.close()
    runCatching { entry.link.close() }
    runCatching { onLinkClosed(entry.link.label, entry.reason ?: "unknown") }
    val lost = ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link ${entry.link.label} closed")
    pipes.onLinkDetached(entry, lost)
    (local.values + remote.values).filter { it.link === entry }.forEach { it.abort(lost) }
    entry.done.complete()
    if (remaining.isEmpty()) closeIfEmpty()
  }

  private fun closeIfEmpty() {
    val shouldClose = synchronized(this) {
      if (closed || attached.value.isNotEmpty()) return
      closed = true
      true
    }
    if (shouldClose) finishClose(emptyList())
  }

  private suspend fun keepalive() {
    val tick = (keepaliveMillis / 2).coerceAtLeast(MIN_TICK_MILLIS)
    while (scope.isActive) {
      delay(tick)
      val now = clock()
      for (entry in attached.value) {
        if (now - entry.lastInbound >= halfOpenMillis) {
          entry.reason = entry.reason ?: "half-open ${now - entry.lastInbound} ms"
          runCatching { entry.link.close() }
          detach(entry)
        } else if (now - entry.lastOutbound >= keepaliveMillis) {
          val ping = OutboundItem.Frame(0, codec.pingFrame(now))
          if (entry.controlOutbound.trySend(ping).isSuccess) entry.lastOutbound = now
        }
      }
    }
  }

  override fun close() {
    val entries = synchronized(this) {
      if (closed) return
      closed = true
      attached.value.also {
        attached.value = emptyList()
        labels.value = emptyList()
      }
    }
    finishClose(entries)
  }

  private fun finishClose(entries: List<AttachedLink>) {
    val lost = ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Session closed")
    pipes.closeAll(lost)
    entries.forEach { entry ->
      entry.controlOutbound.close()
      entry.outbound.close()
      runCatching { entry.link.close() }
      entry.done.complete()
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
