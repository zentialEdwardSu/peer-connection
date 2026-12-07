
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.spi.MAX_QUIC_NUMBER
import com.betterhv.transport.core.spi.QuicFailure
import com.betterhv.transport.core.spi.QuicFailureDomain
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicInteger

internal class QuicPacket(val bytes: ByteArray, private val reserved: AutoCloseable) : AutoCloseable {
  override fun close() = reserved.close()
}

internal class QuicSessionLink<F : Any>(
  private val owner: PeerConnection<F>,
  private val link: MultiplexedLink,
  private val authorization: QuicAuthorization,
  private val budget: QuicBudget,
  private val resolvePipe: (String) -> (suspend (DataPipe) -> Unit)?,
) {
  val route get() = link.route
  private val job = SupervisorJob(owner.scope.coroutineContext[Job])
  val scope = CoroutineScope(owner.scope.coroutineContext + job)
  private val controlStream = CompletableDeferred<TransportStream>(job)
  private val ready = CompletableDeferred<Unit>(job)
  private val identifying = AtomicInteger()
  private val streams = mutableMapOf<Long, TransportStream>()
  private val pipes = mutableSetOf<QuicDataPipe>()
  private val pendingLimit = minOf(4, budget.maxStreams)
  @Volatile private var control: QuicControl? = null
  @Volatile private var committing = false
  @Volatile var state = LinkState.Attaching
    private set
  @Volatile var lastInbound = System.nanoTime()
    private set
  @Volatile private var commitHash: ByteArray? = null
  val frameLimit = minOf(owner.session.capabilities.maxRecordBytes, QUIC_FRAME_LIMIT)
  val writableFrameLimit get() = minOf(frameLimit, budget.frameLimit(true))

  init {
    job.invokeOnCompletion { control?.releaseInput() }
  }

  suspend fun attach(random: (Int) -> ByteArray, authorize: (consume: Boolean) -> Unit) {
    val attach = QuicAttach(link, authorization, random)
    attach.verifyTls()
    link.configureBudget(budget)
    scope.launch { acceptLoop() }
    val flight = scope.async {
      val (input, stream) = startControl()
      val channel = QuicControl(stream, input, random) { budget.buffer(true, it, budget.flow(route, 0)) }
      control = channel
      try {
        val hash = attach.prove(channel)
        committing = true
        attach.commit(channel, hash, authorize)
        commitHash = hash
        true
      } finally {
        if (commitHash == null) channel.releaseInput()
      }
    }
    try {
      val attached = withTimeoutOrNull(authorization.timeoutMillis()) { flight.await() }
      if (attached != true) {
        val stage = control?.progress() ?: "waiting for stream 0"
        quicFailure(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, "QUIC attachment timed out ($stage)")
      }
    } finally {
      flight.cancel()
    }
  }

  private suspend fun startControl(): Pair<QuicReader, TransportStream> {
    val stream = if (link.client) link.openStream() else controlStream.await()
    if (stream.streamId != 0L) quicMismatch("Invalid QUIC control stream ID")
    val input = QuicReader(stream, control = true)
    try {
      if (link.client) stream.writeChunks(byteArrayOf(QUIC_CONTROL.toByte()))
      else if (input.byte() != QUIC_CONTROL) quicMismatch("Invalid QUIC control stream type")
      return input to stream
    } catch (error: Throwable) {
      input.close()
      throw error
    }
  }

  fun publish() {
    link.ready()
    state = LinkState.Ready
    ready.complete(Unit)
    scope.launch { controlLoop(checkNotNull(control)) }
  }

  private suspend fun acceptLoop() = guardLink {
    while (true) {
      val stream = link.acceptStream() ?: break
      val id = stream.streamId
      if (id == 0L && !link.client) {
        if (!controlStream.complete(stream)) quicMismatch("Duplicate QUIC control stream")
      } else if (!validBusinessId(id, remote = true)) {
        stream.reject(ExchangeException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Illegal QUIC stream"))
      } else {
        acceptBusiness(stream, ready.isCompleted || committing)
      }
    }
    owner.loseQuic(this, null)
  }

  private fun validBusinessId(id: Long, remote: Boolean): Boolean {
    val fromClient = link.client != remote
    return id in 1..MAX_QUIC_NUMBER && id % 4 == if (fromClient) 0L else 1L
  }

  private fun acceptBusiness(stream: TransportStream, authenticatingCommit: Boolean) {
    if (identifying.incrementAndGet() > pendingLimit) {
      identifying.decrementAndGet()
      stream.reject(ExchangeException(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "Too many unidentified streams"))
      return
    }
    // A bounded classifier may read a header when business slots are full to send a wire-level rejection.
    val reservation = runCatching { budget.stream() }.getOrNull()
    scope.launch(start = CoroutineStart.UNDISPATCHED) {
      val reader = businessReader(stream)
      var pending = true
      try {
        val head = withTimeoutOrNull(3000) {
          val type = reader.byte()
          if (type == QUIC_CONTROL) {
            val error = ExchangeException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Control on another stream")
            owner.loseQuic(this@QuicSessionLink, error)
            throw error
          }
          if (!authenticatingCommit) quicMismatch("Business stream before QUIC attach proof")
          readHead(type, reader)
        } ?: quicFailure(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, "QUIC stream preface timed out")
        ready.await()
        register(stream)
        if (reservation != null) {
          identifying.decrementAndGet()
          pending = false
        }
        when (head) {
          is Int -> {
            if (reservation == null) quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "No Exchange slot")
            owner.serveQuic(this@QuicSessionLink, head, stream, reader, reservation)
          }
          is String -> acceptPipe(head, stream, reader, reservation)
        }
      } catch (error: Exception) {
        stream.reject(error)
      } finally {
        if (pending) identifying.decrementAndGet()
        reader.close()
        unregister(stream)
        reservation?.close()
      }
    }
  }

  private suspend fun readHead(type: Int, reader: QuicReader): Any = when (type) {
    QUIC_EXCHANGE -> {
      val id = reader.number()
      if (id !in 1..Int.MAX_VALUE.toLong() || (id % 2 == 1L) == owner.session.initiator) {
        quicMismatch("Invalid remote logical exchange ID")
      }
      id.toInt()
    }
    QUIC_PIPE -> decodeName(reader)
    else -> quicMismatch("Unknown QUIC stream type")
  }

  private suspend fun decodeName(reader: QuicReader): String {
    val name = try {
      reader.bytes(reader.size(128)).decodeToString(throwOnInvalidSequence = true)
    } catch (_: java.nio.charset.CharacterCodingException) {
      quicMismatch("Invalid UTF-8 pipe name")
    }
    if (!PipeCodec.validName(name)) quicMismatch("Invalid QUIC pipe name")
    return name
  }

  suspend fun openBusinessStream(): TransportStream {
    val stream = link.openStream()
    try {
      if (!validBusinessId(stream.streamId, remote = false)) quicMismatch("Invalid local QUIC stream ID")
      register(stream)
      return stream
    } catch (error: Exception) {
      stream.reject(error)
      throw error
    }
  }

  private fun register(stream: TransportStream) = synchronized(streams) {
    if (state == LinkState.Closed) quicFailure(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC link closed")
    if (streams.putIfAbsent(stream.streamId, stream) != null) quicMismatch("Duplicate QUIC stream")
  }

  fun identifyingCount(): Int = identifying.get()

  fun streamCount(): Int = synchronized(streams) { streams.size }

  fun unregister(stream: TransportStream) {
    synchronized(streams) { streams.remove(stream.streamId, stream) }
  }

  suspend fun openPipe(name: String): DataPipe {
    if (!owner.supportsPipes) {
      throw TransportException(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Peer does not support data pipes")
    }
    require(PipeCodec.validName(name)) { "Invalid pipe name" }
    val reserved = budget.stream()
    var opened: TransportStream? = null
    var reader: QuicReader? = null
    try {
      val pipe = withTimeoutOrNull(Exchange.DEFAULT_TIMEOUT_MILLIS) {
        val stream = openBusinessStream().also { opened = it }
        val nameBytes = name.encodeToByteArray()
        stream.writeChunks(byteArrayOf(QUIC_PIPE.toByte()) + quicNumber(nameBytes.size.toLong()) + nameBytes)
        val input = businessReader(stream).also { reader = it }
        when (input.byte()) {
          0 -> dataPipe(name, stream, input, reserved)
          1 -> {
            val code = input.number()
            if (input.byteOrEof() != null) quicMismatch("Data after QUIC pipe rejection")
            stream.close()
            unregister(stream)
            opened = null
            throw QuicFailure(QuicFailureDomain.APPLICATION, code, "Peer rejected pipe")
          }
          else -> quicMismatch("Invalid pipe response")
        }
      }
      return pipe ?: quicFailure(TransportErrorCode.ERROR_STALLED, "QUIC pipe was not accepted")
    } catch (error: Exception) {
      opened?.let {
        it.reject(error)
        unregister(it)
      }
      reader?.close()
      reserved.close()
      if (error is QuicFailure) throw ExchangeException(error.code, error.message.orEmpty(), error)
      throw error
    }
  }

  private fun dataPipe(
    name: String,
    stream: TransportStream,
    input: QuicReader,
    reserved: AutoCloseable,
  ): QuicDataPipe = synchronized(pipes) {
    if (state == LinkState.Closed) quicFailure(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC link closed")
    lateinit var pipe: QuicDataPipe
    pipe = QuicDataPipe(name, route.linkLabel, stream, input, { reserveWrite(stream, it) }) {
      synchronized(pipes) { pipes.remove(pipe) }
      reserved.close()
      unregister(stream)
    }
    pipes.add(pipe)
    pipe
  }

  private suspend fun acceptPipe(name: String, stream: TransportStream, input: QuicReader, reserved: AutoCloseable?) {
    if (input.buffered()) quicMismatch("Payload before QUIC pipe admission")
    val handler = if (owner.supportsPipes) resolvePipe(name) else null
    if (reserved == null || handler == null) {
      val code = if (reserved == null) TransportErrorCode.ERROR_RESOURCE_EXHAUSTED else
        TransportErrorCode.ERROR_UNSUPPORTED_MODE
      stream.writeChunks(byteArrayOf(1) + quicNumber(code.wireCode.toLong()))
      stream.closeWrite()
      stream.close()
      return
    }
    stream.acceptPipe()
    val pipe = dataPipe(name, stream, input, reserved)
    try {
      handler(pipe)
      if (pipe.remoteFinished()) pipe.closeWrite()
    } catch (cancelled: CancellationException) {
      throw cancelled
    } catch (_: Exception) {
      pipe.reset(TransportErrorCode.ERROR_INTERNAL)
    } finally {
      pipe.close()
    }
  }

  suspend fun sendFrame(stream: TransportStream, frame: F) {
    val bytes = encode(frame, writableFrameLimit)
    reserveWrite(stream, bytes.size).use {
      val prefix = quicNumber(bytes.size.toLong())
      reserveWrite(stream, prefix.size).use { stream.writeChunks(prefix) }
      stream.writeChunks(bytes) { reserveWrite(stream, it) }
    }
  }

  fun businessReader(stream: TransportStream) = QuicReader(stream, budget.flow(route, stream.streamId)) {
    budget.buffer(false, it, budget.flow(route, stream.streamId))
  }

  private fun reserveWrite(stream: TransportStream, size: Int) =
    budget.buffer(true, size, budget.flow(route, stream.streamId))

  suspend fun readPacket(reader: QuicReader): QuicPacket? {
    val first = reader.byteOrEof() ?: return null
    val length = reader.size(minOf(frameLimit, budget.frameLimit(false)), first)
    val reserved = budget.awaitBuffer(false, length, checkNotNull(reader.flow), "core")
    return try {
      QuicPacket(reader.bytes(length), reserved)
    } catch (error: Throwable) {
      reserved.close()
      throw error
    }
  }

  private fun encode(frame: F, limit: Int): ByteArray {
    val bytes = owner.codec.encodeFrame(frame)
    if (bytes.size > limit) quicFailure(TransportErrorCode.ERROR_MESSAGE_TOO_LARGE, "QUIC frame exceeds limit")
    return bytes
  }

  fun decode(bytes: ByteArray): F = try {
    owner.codec.decodeFrame(bytes)
  } catch (_: Exception) {
    quicMismatch("Invalid QUIC frame")
  }

  suspend fun notify(frame: F): Boolean {
    if (state != LinkState.Ready) return false
    val bytes = encode(frame, writableFrameLimit)
    val reserved = budget.buffer(true, bytes.size, budget.flow(route, 0))
    var writing = false
    return try {
      reserved.use { checkNotNull(control).send(QuicOp.NOTIFY, bytes) { writing = true } }
      true
    } catch (error: Exception) {
      if (writing) owner.loseQuic(this, error)
      if (error is CancellationException || !writing) throw error
      false
    }
  }

  suspend fun probe(timeoutMillis: Long): Boolean = try {
    state == LinkState.Ready && checkNotNull(control).probe(timeoutMillis)
  } catch (cancelled: CancellationException) {
    throw cancelled
  } catch (_: Exception) {
    false
  }

  private class Notification(val bytes: ByteArray, val reserved: AutoCloseable)

  private suspend fun controlLoop(control: QuicControl) = guardLink {
    val notifications = Channel<Notification>(32, onUndeliveredElement = { it.reserved.close() })
    val delivery = scope.launch {
      for (notification in notifications) {
        notification.reserved.use { owner.deliverQuicNotification(decode(notification.bytes)) }
      }
    }
    delivery.invokeOnCompletion { if (it != null && it !is CancellationException) owner.loseQuic(this, it) }
    try {
      while (true) {
        val op = control.next()
        lastInbound = System.nanoTime()
        when (op) {
          QuicOp.NOTIFY -> receiveNotification(control, notifications)
          QuicOp.COMMIT, QuicOp.COMMITTED -> {
            if (authorization.proposer != (op == QuicOp.COMMITTED)) quicMismatch("Unexpected commit replay")
            val hash = control.body(op)
            if (!hash.contentEquals(commitHash)) quicAuthenticationFailed()
            if (op == QuicOp.COMMIT) control.send(QuicOp.COMMITTED, hash)
          }
          else -> control.handle(op)
        }
      }
    } finally {
      notifications.cancel()
      delivery.cancel()
      control.releaseInput()
    }
  }

  private suspend fun receiveNotification(control: QuicControl, queue: Channel<Notification>) {
    val length = control.bodySize(QuicOp.NOTIFY, minOf(frameLimit, budget.frameLimit(false)))
    val reserved = budget.buffer(false, length, budget.flow(route, 0), "notify-queue")
    try {
      if (queue.trySend(Notification(control.readBytes(length), reserved)).isSuccess) return
      quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "QUIC notification queue full")
    } catch (error: Exception) {
      reserved.close()
      throw error
    }
  }

  private suspend fun guardLink(block: suspend () -> Unit) {
    try {
      block()
    } catch (cancelled: CancellationException) {
      throw cancelled
    } catch (error: Exception) {
      owner.loseQuic(this, error)
    }
  }

  fun close(error: Throwable?) {
    val current = synchronized(streams) {
      if (state == LinkState.Closed) return
      state = LinkState.Closed
      streams.values.toList().also { streams.clear() }
    }
    val code = when (error) {
      is QuicFailure -> error.code
      is ExchangeException -> error.code
      is CancellationException -> TransportErrorCode.ERROR_CANCELLED
      null -> TransportErrorCode.ERROR_CODE_UNSPECIFIED
      else -> TransportErrorCode.ERROR_INTERNAL
    }
    runCatching { link.close(code.wireCode.toLong()) }
    control?.close()
    synchronized(pipes) { pipes.toList() }.forEach { it.reset(TransportErrorCode.ERROR_CONNECTION_REFUSED) }
    current.forEach { runCatching { it.close() } }
    scope.cancel()
  }
}
