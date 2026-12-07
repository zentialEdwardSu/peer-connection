package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.codec.RecordCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/** A full-duplex byte stream bound to one link. Reads return chunks independently of write boundaries. */
interface DataPipe : AutoCloseable {
  val name: String
  val linkLabel: String
  suspend fun write(bytes: ByteArray)
  suspend fun read(): ByteArray?
  suspend fun closeWrite()
  fun reset(code: TransportErrorCode = TransportErrorCode.ERROR_STREAM_RESET)
  override fun close()
}

internal class PipeMultiplexer<F : Any>(
  private val connection: PeerConnection<F>,
  private val resolveHandler: (String) -> (suspend (DataPipe) -> Unit)?,
) {
  private val activePipes = mutableMapOf<Int, Pipe>()
  private val localParity = if (connection.session.initiator) 1 else 0
  private var nextId = if (connection.session.initiator) 1 else 2
  private val maxStreams = connection.session.capabilities.maxStreams.coerceAtLeast(1)
  private val initialWindow = minOf(
    DEFAULT_INITIAL_WINDOW_BYTES.toLong(),
    connection.session.capabilities.maxInflightBytes.coerceAtLeast(1L),
  ).toInt()

  suspend fun openPipe(
    name: String,
    label: String? = null,
    timeoutMillis: Long = Exchange.DEFAULT_TIMEOUT_MILLIS,
  ): DataPipe {
    if (!connection.supportsPipes) {
      throw TransportException(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Peer does not support data pipes")
    }
    require(PipeCodec.validName(name)) { "Invalid pipe name" }
    val pipe = registerLocal(name, label)
    return try {
      pipe.sendControl(PipeFrame.Open(name, pipe.receiveWindow))
      withTimeoutOrNull(timeoutMillis) { pipe.accepted.await() }
        ?: throw ExchangeException(TransportErrorCode.ERROR_STALLED, "Pipe $name was not accepted")
      pipe.ensureActive()
      pipe
    } catch (error: Exception) {
      pipe.reset(TransportErrorCode.ERROR_CANCELLED)
      throw error
    }
  }

  private fun registerLocal(name: String, label: String?): Pipe = synchronized(connection) {
    val link = connection.pickLink(label)
      ?: throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "No link is up for pipe $name")
    if (link.state != LinkState.Ready) {
      throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link draining")
    }
    if (activePipes.size >= maxStreams || nextId <= 0) {
      throw ExchangeException(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "Cannot open another pipe")
    }
    val id = nextId
    nextId += 2
    Pipe(id, name, link, reserved = connection.reserveRecordStream()).also { activePipes[id] = it }
  }

  fun onFrame(link: PeerConnection<F>.AttachedLink, id: Int, plaintext: ByteArray) {
    val frame = PipeCodec.decode(plaintext)
    if (frame is PipeFrame.Open) {
      acceptOpen(link, id, frame)
      return
    }
    val pipe = synchronized(connection) { activePipes[id] }
    if (pipe != null && pipe.link !== link) mismatch("Pipe frame on another link")
    if (pipe?.link === link) pipe.receive(frame)
  }

  private fun acceptOpen(link: PeerConnection<F>.AttachedLink, id: Int, frame: PipeFrame.Open) {
    val handler = resolveHandler(frame.name)
    val pipe = try {
      registerRemote(link, id, frame, handler != null) ?: return
    } catch (error: ExchangeException) {
      connection.sendPipeControl(link, pipeRecord(id, PipeFrame.Reset(error.code)))
      return
    }
    pipe.sendControl(PipeFrame.Accept(pipe.receiveWindow))
    connection.scope.launch { runHandler(pipe, checkNotNull(handler)) }
  }

  private fun registerRemote(
    link: PeerConnection<F>.AttachedLink,
    id: Int,
    frame: PipeFrame.Open,
    hasHandler: Boolean,
  ): Pipe? = synchronized(connection) {
    if (!connection.isAttached(link)) return null
    if (id % 2 == localParity || id in activePipes) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Invalid pipe open id $id")
    }
    val rejection = when {
      link.state == LinkState.Draining -> TransportErrorCode.ERROR_CONNECTION_REFUSED
      !hasHandler -> TransportErrorCode.ERROR_UNSUPPORTED_MODE
      activePipes.size >= maxStreams -> TransportErrorCode.ERROR_RESOURCE_EXHAUSTED
      else -> null
    }
    if (rejection != null) throw ExchangeException(rejection, "Cannot accept pipe ${frame.name}")
    Pipe(id, frame.name, link, frame.initialWindow, connection.reserveRecordStream()).also { activePipes[id] = it }
  }

  private suspend fun runHandler(pipe: Pipe, handler: suspend (DataPipe) -> Unit) {
    try {
      pipe.ensureActive()
      handler(pipe)
      if (pipe.hasRemoteEof()) pipe.closeWrite()
    } catch (cancelled: CancellationException) {
      throw cancelled
    } catch (_: Throwable) {
      pipe.reset(TransportErrorCode.ERROR_INTERNAL)
    } finally {
      pipe.close()
    }
  }

  fun onLinkDetached(link: PeerConnection<F>.AttachedLink, cause: ExchangeException) {
    val pipes = synchronized(connection) { activePipes.values.filter { it.link === link } }
    pipes.forEach { it.abort(cause) }
  }

  fun hasPipes(link: PeerConnection<F>.AttachedLink): Boolean =
    synchronized(connection) { activePipes.values.any { it.link === link } }

  fun closeAll(cause: ExchangeException) {
    val pipes = synchronized(connection) { activePipes.values.toList() }
    pipes.forEach { it.abort(cause) }
  }

  private fun pipeRecord(id: Int, frame: PipeFrame) =
    OutboundRecord(id, PipeCodec.encode(frame), RecordCodec.FLAG_ENCRYPTED or RecordCodec.FLAG_PIPE)

  private inner class Pipe(
    private val id: Int,
    override val name: String,
    val link: PeerConnection<F>.AttachedLink,
    sendWindow: Int = 0,
    private val reserved: AutoCloseable? = null,
  ) : DataPipe {
    override val linkLabel: String get() = link.link.label
    val accepted = CompletableDeferred<Unit>()
    val receiveWindow = connection.recordPipeLimit(false, initialWindow)
    private val budgetFlow = Any()

    private val lock = Any()
    private val writeMutex = Mutex()
    private val inbound = Channel<QuicChunk>(Channel.UNLIMITED, onUndeliveredElement = QuicChunk::close)
    private val failure = CompletableDeferred<ExchangeException>()
    private val maxChunkBytes = (link.cipher.maxFrameBytes - PipeCodec.DATA_HEADER_BYTES).coerceAtLeast(1)
    private var sendWindowLimit = sendWindow
    private var availableSendWindow = sendWindow
    private var creditChanged = CompletableDeferred<Unit>()
    private var remainingRecvCredit = receiveWindow
    private var consumedSinceWindow = 0
    private var remoteEof = false
    private var localWriteClosed = false
    private var terminated: ExchangeException? = null

    fun ensureActive() = synchronized(lock) { terminated?.let { throw it } }

    fun hasRemoteEof(): Boolean = synchronized(lock) { remoteEof }

    fun sendControl(frame: PipeFrame) = connection.sendPipeControl(link, pipeRecord(id, frame))

    fun receive(frame: PipeFrame) {
      val valid = when (frame) {
        is PipeFrame.Accept -> accept(frame.initialWindow)
        is PipeFrame.Data -> buffer(frame.bytes)
        is PipeFrame.Window -> addCredit(frame.delta)
        PipeFrame.Fin -> receiveFin()
        is PipeFrame.Reset -> {
          abort(ExchangeException(frame.code, "Peer reset pipe $name"))
          true
        }
        is PipeFrame.Open -> false
      }
      if (!valid) reset(TransportErrorCode.ERROR_PROTOCOL_MISMATCH)
    }

    private fun accept(window: Int): Boolean = synchronized(lock) {
      if (sendWindowLimit != 0 || terminated != null) return false
      sendWindowLimit = window
      availableSendWindow = window
      accepted.complete(Unit)
      true
    }

    private fun buffer(bytes: ByteArray): Boolean = synchronized(lock) {
      if (remoteEof || sendWindowLimit == 0 || bytes.size > remainingRecvCredit) return false
      if (terminated != null) return false
      val charge = try {
        connection.reserveRecordPipe(false, bytes.size, budgetFlow)
      } catch (_: ExchangeException) {
        return false
      }
      remainingRecvCredit -= bytes.size
      val result = inbound.trySend(QuicChunk(bytes, charge))
      if (result.isFailure) charge?.close()
      result.isSuccess
    }

    private fun addCredit(delta: Int): Boolean = synchronized(lock) {
      if (delta > sendWindowLimit - availableSendWindow) return false
      availableSendWindow += delta
      val waiter = creditChanged
      creditChanged = CompletableDeferred()
      waiter.complete(Unit)
      true
    }

    private fun receiveFin(): Boolean {
      val shouldRelease = synchronized(lock) {
        if (sendWindowLimit == 0 || remoteEof) return false
        remoteEof = true
        inbound.close()
        localWriteClosed
      }
      if (shouldRelease) release()
      return true
    }

    override suspend fun read(): ByteArray? {
      ensureActive()
      val result = try {
        inbound.receiveCatching()
      } catch (cancelled: CancellationException) {
        // A cancelled receive can have dequeued a chunk before its coroutine resumed.
        reset(TransportErrorCode.ERROR_CANCELLED)
        throw cancelled
      }
      val chunk = result.getOrNull()
      return chunk.use {
        ensureActive()
        result.exceptionOrNull()?.let { throw it }
        if (chunk == null) return@use null
        val delta = consumed(chunk.bytes.size)
        if (delta > 0) sendControl(PipeFrame.Window(delta))
        chunk.bytes
      }
    }

    private fun consumed(size: Int): Int = synchronized(lock) {
      consumedSinceWindow += size
      val threshold = (receiveWindow / 2).coerceAtLeast(1)
      if (remoteEof || terminated != null || consumedSinceWindow < threshold) return 0
      val delta = consumedSinceWindow
      consumedSinceWindow = 0
      remainingRecvCredit += delta
      delta
    }

    private suspend fun nextChunkSize(remaining: Int): Int {
      while (true) {
        val waiter = synchronized(lock) {
          terminated?.let { throw it }
          val size = minOf(remaining, availableSendWindow, connection.recordPipeLimit(true, maxChunkBytes))
          if (size > 0) {
            availableSendWindow -= size
            return size
          }
          creditChanged
        }
        waiter.await()
      }
    }

    override suspend fun write(bytes: ByteArray) = writeMutex.withLock {
      checkWritable()
      try {
        var offset = 0
        while (offset < bytes.size) {
          val size = nextChunkSize(bytes.size - offset)
          sendChunk(bytes, offset, size)
          offset += size
        }
      } catch (cancelled: CancellationException) {
        reset(TransportErrorCode.ERROR_CANCELLED)
        throw cancelled
      } catch (error: ExchangeException) {
        reset(error.code)
        throw error
      }
    }

    private suspend fun sendChunk(bytes: ByteArray, offset: Int, size: Int) {
      val retained = connection.awaitRecordPipe(3 * size + 64, budgetFlow, failure)
      try {
        sendData(PipeFrame.Data(bytes.copyOfRange(offset, offset + size)), retained)
      } catch (error: Throwable) {
        retained?.close()
        throw error
      }
    }

    private fun checkWritable() = synchronized(lock) {
      terminated?.let { throw it }
      if (localWriteClosed) throw ExchangeException(TransportErrorCode.ERROR_STREAM_RESET, "Pipe $name is write-closed")
    }

    private suspend fun sendData(frame: PipeFrame, retained: AutoCloseable? = null) {
      try {
        link.enqueuePipe(pipeRecord(id, frame), failure, retained)
      } catch (error: ClosedSendChannelException) {
        throw ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Link $linkLabel closed", error)
      }
    }

    override suspend fun closeWrite() = writeMutex.withLock {
      if (synchronized(lock) { localWriteClosed }) return@withLock
      try {
        sendData(PipeFrame.Fin)
      } catch (cancelled: CancellationException) {
        reset(TransportErrorCode.ERROR_CANCELLED)
        throw cancelled
      }
      val shouldRelease = synchronized(lock) {
        localWriteClosed = true
        remoteEof
      }
      if (shouldRelease) release()
    }

    override fun reset(code: TransportErrorCode) {
      if (abort(ExchangeException(code, "Pipe $name reset"))) {
        sendControl(PipeFrame.Reset(code))
      }
    }

    fun abort(cause: ExchangeException): Boolean {
      val aborted = synchronized(lock) {
        if (terminated != null || (localWriteClosed && remoteEof)) return false
        terminated = cause
        inbound.close(cause)
        while (true) (inbound.tryReceive().getOrNull() ?: break).close()
        accepted.completeExceptionally(cause)
        failure.complete(cause)
        creditChanged.complete(Unit)
        true
      }
      if (aborted) release()
      return aborted
    }

    override fun close() {
      reset(TransportErrorCode.ERROR_CANCELLED)
    }

    private fun release() {
      val removed = synchronized(connection) { activePipes.remove(id, this) }
      if (removed) reserved?.close()
      connection.drainIfIdle(link)
    }
  }

  private companion object {
    const val DEFAULT_INITIAL_WINDOW_BYTES = 64 * 1024
  }
}
