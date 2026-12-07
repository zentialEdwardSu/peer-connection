
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.spi.QuicFailure
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

internal class QuicExchange<F : Any>(
  private val link: QuicSessionLink<F>,
  private val id: Int,
  private val reservation: AutoCloseable,
  private val scope: CoroutineScope,
  remote: TransportStream? = null,
  remoteReader: QuicReader? = null,
  private val released: () -> Unit,
) : AutoCloseable {
  private val lock = Any()
  private val sendLock = Mutex()
  private var stream = remote
  private val ready = kotlinx.coroutines.CompletableDeferred<QuicReader>()
  private val finished = kotlinx.coroutines.CompletableDeferred<Unit>()
  private var opening: kotlinx.coroutines.Deferred<Unit>? = null
  private var closed = false
  private var failure: Throwable? = null
  private val inbound = Channel<QuicPacket>(0, onUndeliveredElement = QuicPacket::close)
  private var reading: kotlinx.coroutines.Job? = null

  fun startReading() = synchronized(lock) {
    if (!closed) reading = scope.launch { readFrames() }
  }

  private suspend fun readFrames() {
    try {
      ready.await().use { input ->
        while (true) inbound.send(link.readPacket(input) ?: break)
      }
      inbound.close()
    } catch (cancelled: CancellationException) {
      inbound.close(cancelled)
      throw cancelled
    } catch (error: Exception) {
      inbound.close(error)
    }
  }

  val label: String get() = link.route.linkLabel
  val maxChunkBytes: Int get() = streamChunkLimit(link.writableFrameLimit)

  init {
    if (remoteReader != null) ready.complete(remoteReader)
  }

  suspend fun send(frame: F): Unit = translate {
    sendLock.withLock {
      val output = output()
      link.sendFrame(output, frame)
    }
  }

  private suspend fun output(): TransportStream {
    val start = synchronized(lock) {
      ensureOpen()
      stream?.let { return it }
      opening ?: scope.async<Unit>(start = kotlinx.coroutines.CoroutineStart.LAZY) {
        val candidate = link.openBusinessStream()
        try {
          candidate.writeChunks(byteArrayOf(QUIC_EXCHANGE.toByte()) + quicNumber(id.toLong()))
          synchronized(lock) {
            ensureOpen()
            stream = candidate
            val input = link.businessReader(candidate)
            ready.complete(input)
          }
        } catch (error: Throwable) {
          link.unregister(candidate)
          candidate.reject(error)
          throw error
        }
      }.also { opening = it }
    }
    start.await()
    return synchronized(lock) {
      ensureOpen()
      checkNotNull(stream)
    }
  }

  suspend fun first(): F? = nextFrame()

  private suspend fun nextFrame(): F? {
    val received = inbound.receiveCatching()
    received.exceptionOrNull()?.let { throw it }
    return received.getOrNull()?.use { link.decode(it.bytes) }
  }

  suspend fun receive(timeoutMillis: Long): F = translate {
    val result = withTimeoutOrNull(timeoutMillis) {
      synchronized(lock) { ensureOpen() }
      nextFrame() ?: disconnected()
    }
    result ?: quicFailure(TransportErrorCode.ERROR_STALLED, "No reply within ${timeoutMillis} ms")
  }

  private suspend fun <T> translate(block: suspend () -> T): T = try {
    block()
  } catch (error: CancellationException) {
    abort(error)
    throw error
  } catch (error: QuicFailure) {
    abort(error)
    throw ExchangeException(error.code, error.message.orEmpty(), error)
  } catch (error: ExchangeException) {
    if (error.code != TransportErrorCode.ERROR_STALLED) abort(error)
    throw error
  }

  private fun ensureOpen() {
    failure?.let { throw it }
    if (closed) disconnected()
  }

  private fun disconnected(): Nothing =
    quicFailure(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC exchange closed")

  suspend fun awaitClosed() = finished.await()

  fun abort(cause: Throwable) = terminate(cause)

  override fun close() = terminate(null)

  private fun terminate(cause: Throwable?) {
    val (current, pendingOpen) = synchronized(lock) {
      if (closed) return
      closed = true
      failure = cause
      opening?.cancel()
      inbound.close(cause)
      reading?.cancel()
      ready.completeExceptionally(
        cause ?: ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC exchange closed"),
      )
      stream to opening
    }
    if (current == null) {
      if (pendingOpen == null) release() else pendingOpen.invokeOnCompletion { release() }
    } else if (cause != null) {
      current.reject(cause)
      release()
    } else {
      val finishing = scope.launch {
        sendLock.withLock { current.closeWrite() }
      }
      finishing.invokeOnCompletion { error ->
        if (error == null) current.close() else current.reject(error)
        release()
      }
    }
  }

  private fun release() {
    stream?.let(link::unregister)
    reservation.close()
    released()
    finished.complete(Unit)
  }
}

internal fun TransportStream.reject(error: Throwable) {
  val code = when (error) {
    is ExchangeException -> error.code
    is QuicFailure -> error.code
    is CancellationException -> TransportErrorCode.ERROR_CANCELLED
    else -> TransportErrorCode.ERROR_INTERNAL
  }
  val wireCode = if (code.wireCode > 0) code.wireCode else TransportErrorCode.ERROR_STREAM_RESET.wireCode
  runCatching { reset(wireCode.toLong()) }
  runCatching { close() }
}
