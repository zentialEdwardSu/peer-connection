
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.spi.MAX_QUIC_NUMBER
import com.betterhv.transport.core.spi.QuicTlsResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Adapts one authenticated engine connection. Only the core attach state machine publishes its route. */
internal class QuicLink(
  private val engine: QuicPortSession,
  scope: CoroutineScope,
  override val route: LinkRoute,
  private val connection: Long,
  override val client: Boolean,
  override val tls: QuicTlsResult,
) : MultiplexedLink {
  private val mutableState = MutableStateFlow(LinkState.Attaching)
  override val state = mutableState.asStateFlow()
  private val accepted = Channel<TransportStream>(16)
  private val streams = ConcurrentHashMap<Long, Stream>()
  private val stopping = AtomicBoolean()
  private lateinit var budget: QuicBudget

  init {
    val events = scope.launch {
      try {
        while (true) dispatch(engine.receive() ?: break)
        accepted.close()
      } catch (error: Exception) {
        accepted.close(error)
        streams.values.forEach { it.fail(error) }
      }
    }
    events.invokeOnCompletion { close(0) }
  }

  override fun configureBudget(budget: QuicBudget) {
    check(!this::budget.isInitialized)
    this.budget = budget
    engine.installReceiveBudget { physical, size ->
      require(physical != 0L)
      budget.buffer(false, size, budget.flow(route, physical), "port-rx")
    }
    engine.installControlReceiveBudget(budget.controlIngress(route, expectType = !client)::claim)
  }

  override fun ready() {
    engine.ensureOpen()
    if (!mutableState.compareAndSet(LinkState.Attaching, LinkState.Ready)) quicMismatch("QUIC engine already closed")
  }

  override suspend fun openStream(): TransportStream {
    var opened: Stream? = null
    engine.submit(
      QuicCommand.OPEN_BIDI, connection,
      opened = { opened = addStream(it.handle, quicBuffer(it.body).long) },
      abandoned = { streams.remove(it) },
    )
    return checkNotNull(opened)
  }

  override suspend fun acceptStream(): TransportStream? {
    val result = accepted.receiveCatching()
    result.exceptionOrNull()?.let { throw it }
    return result.getOrNull()
  }

  internal fun liveStreams(): Int = streams.size

  private fun addStream(handle: Long, id: Long): Stream {
    if (stopping.get() || streams.size >= 128) {
      quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "QUIC engine stream limit")
    }
    if (handle <= 0 || id !in 0..MAX_QUIC_NUMBER) quicMismatch("Invalid QUIC stream identity")
    val stream = Stream(handle, id)
    if (streams.putIfAbsent(handle, stream) != null) quicMismatch("Duplicate QUIC engine stream")
    return stream
  }

  private fun dispatch(event: QuicEngineEvent) {
    if (event.kind == QuicEventKind.CLOSED && event.handle == connection) {
      if (!event.normalClose()) throw event.error()
      close(0)
      return
    }
    if (event.parent != connection) quicMismatch("QUIC event belongs to another connection")
    when (event.kind) {
      QuicEventKind.STREAM -> incomingStream(event)
      QuicEventKind.READABLE, QuicEventKind.PEER_FIN -> streams[event.handle]?.signal()
      QuicEventKind.PEER_RESET, QuicEventKind.PEER_STOP -> streams[event.handle]?.fail(event.error())
      QuicEventKind.CLOSED -> streams[event.handle]?.peerClosed(event)
      else -> quicMismatch("Unexpected QUIC connection event")
    }
  }

  private fun incomingStream(event: QuicEngineEvent) {
    if (event.body.size != 9) quicMismatch("Invalid QUIC STREAM event")
    val input = quicBuffer(event.body)
    val id = input.long
    val bidi = input.get().toInt()
    val stream = addStream(event.handle, id)
    if (bidi != 1 || id and 2L != 0L) {
      stream.reset(14)
    } else if (!accepted.trySend(stream).isSuccess) {
      stream.reset(21)
    }
  }

  override fun close(code: Long) {
    if (!stopping.compareAndSet(false, true)) return
    mutableState.value = LinkState.Closed
    accepted.close()
    val closed = ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC engine connection closed")
    streams.values.forEach { it.fail(closed) }
    engine.release(connection, code) {
      engine.close()
      streams.clear()
    }
  }

  private inner class Stream(private val handle: Long, override val streamId: Long) : TransportStream {
    private val closed = AtomicBoolean()
    private val failure = AtomicReference<Throwable?>()
    private val readable = Channel<Unit>(Channel.CONFLATED)
    private val failed = CompletableDeferred<Throwable>()
    private val sendLock = Mutex()
    private var fin: Deferred<QuicEngineEvent>? = null
    private var eof = false
    @Volatile private var nativeClosed = false
    override val maxChunkBytes: Int get() =
      if (streamId == 0L) QUIC_CHUNK else budget.chunkLimit(true)

    fun peerClosed(event: QuicEngineEvent) {
      if (event.normalClose()) {
        nativeClosed = true
        signal()
      } else {
        fail(event.error())
      }
    }

    fun signal() {
      readable.trySend(Unit)
    }

    fun fail(error: Throwable) {
      if (failure.compareAndSet(null, error)) {
        readable.close(error)
        failed.complete(error)
      }
    }

    override suspend fun write(bytes: ByteArray) = submitBytes(bytes, critical = streamId == 0L)

    override suspend fun writeApplication(bytes: ByteArray) = submitBytes(bytes, critical = false)

    private suspend fun submitBytes(bytes: ByteArray, critical: Boolean) = sendLock.withLock {
      ensureWritable()
      require(bytes.size <= maxChunkBytes)
      if (bytes.isEmpty()) return@withLock
      val retained = if (critical) budget.controlBuffer(true, bytes.size) else
        budget.buffer(true, bytes.size, budget.flow(route, streamId), "port-send")
      awaitCommand { engine.submit(QuicCommand.SEND, handle, bytes, retained, critical = critical) }
    }

    override suspend fun read(): ByteArray? = readChunk()?.use { it.bytes }

    override suspend fun readChunk(): QuicChunk? = readBounded(minOf(maxChunkBytes, budget.chunkLimit(false)), false)

    override suspend fun readControlChunk(capacity: Int, application: Boolean): QuicChunk? {
      val limit = if (application) budget.chunkLimit(false) else QUIC_CHUNK
      return readBounded(minOf(capacity, limit), application)
    }

    private suspend fun readBounded(capacity: Int, application: Boolean): QuicChunk? {
      while (true) {
        if (eof) return null
        failure.get()?.let { throw it }
        val ready = readable.receiveCatching()
        ready.exceptionOrNull()?.let { throw it }
        if (ready.isClosed) quicMismatch("QUIC stream closed without FIN")
        try {
          val bytes = receiveChunk(capacity, application)
          if (bytes != null) signal() else eof = true
          return bytes
        } catch (error: TransportException) {
          if (error.code != TransportErrorCode.ERROR_STALLED) throw error
          if (nativeClosed) {
            eof = true
            return null
          }
        }
      }
    }

    private fun receiveChunk(size: Int, application: Boolean): QuicChunk? {
      val slot = reserveReceive(size, application)
      var transferred = false
      try {
        val bytes = ByteArray(size)
        val count = engine.read(handle, bytes)
        if (count !in 0..size) quicMismatch("Invalid QUIC engine read size")
        if (count == 0) return null
        if (count == size) {
          transferred = true
          return QuicChunk(bytes, slot)
        }
        val copySlot = reserveReceive(count, application)
        return QuicChunk(bytes.copyOf(count), copySlot)
      } finally {
        if (!transferred) slot.close()
      }
    }

    private fun reserveReceive(size: Int, application: Boolean): AutoCloseable =
      if (streamId == 0L && !application) budget.controlBuffer(false, size)
      else budget.buffer(false, size, budget.flow(route, streamId), "bridge-rx")

    private suspend fun awaitCommand(block: suspend () -> QuicEngineEvent): Unit = coroutineScope {
      val request = async(start = CoroutineStart.UNDISPATCHED) { block() }
      try {
        select<Unit> {
          failed.onAwait { throw it }
          request.onAwait {}
        }
      } finally {
        request.cancel()
      }
    }

    private fun ensureWritable() {
      failure.get()?.let { throw it }
      if (fin != null) quicFailure(TransportErrorCode.ERROR_STREAM_RESET, "QUIC stream is write-closed")
    }

    override suspend fun acceptPipe() = sendLock.withLock {
      ensureWritable()
      val reserved = budget.buffer(true, 1, budget.flow(route, streamId), "port-send")
      awaitCommand { engine.submit(QuicCommand.SEND, handle, retained = reserved, pipeAdmission = true) }
    }

    override suspend fun closeWrite() {
      val completion = sendLock.withLock {
        fin ?: run {
          failure.get()?.let { throw it }
          engine.finishSending(handle).also { fin = it }
        }
      }
      select<Unit> {
        completion.onAwait {}
        failed.onAwait { throw it }
      }
    }

    override fun reset(code: Long) {
      if (!closed.compareAndSet(false, true)) return
      fail(ExchangeException(TransportErrorCode.ERROR_STREAM_RESET, "QUIC stream reset locally"))
      engine.reset(handle, code) { streams.remove(handle, this) }
    }

    override fun close() {
      if (!closed.compareAndSet(false, true)) return
      fail(ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC stream closed locally"))
      engine.release(handle, 0) { streams.remove(handle, this) }
    }
  }
}
