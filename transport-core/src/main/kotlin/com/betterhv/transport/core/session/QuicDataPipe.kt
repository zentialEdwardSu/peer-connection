
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.spi.QuicFailure
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal class QuicDataPipe(
  override val name: String,
  override val linkLabel: String,
  private val stream: TransportStream,
  private val reader: QuicReader,
  private val reserveWrite: (Int) -> AutoCloseable,
  private val release: () -> Unit,
) : DataPipe {
  private val reading = Mutex()
  private val writing = Mutex()
  private val lock = Any()
  private var eof = false
  private var fin = false
  private var ended = false
  private var failure: ExchangeException? = null

  override suspend fun write(bytes: ByteArray): Unit = writing.withLock {
    operation {
      synchronized(lock) {
        if (fin) quicFailure(TransportErrorCode.ERROR_STREAM_RESET, "Pipe is write-closed")
      }
      stream.writeChunks(bytes, reserve = reserveWrite)
    }
  }

  override suspend fun read(): ByteArray? = reading.withLock {
    try {
      operation {
        if (synchronized(lock) { eof }) return@operation null
        val data = reader.raw()
        synchronized(lock) { failure?.let { throw it } }
        if (data == null) finish(read = true)
        data
      }
    } finally {
      if (synchronized(lock) { ended }) reader.close()
    }
  }

  override suspend fun closeWrite(): Unit = writing.withLock {
    operation {
      if (synchronized(lock) { fin }) return@operation
      stream.closeWrite()
      finish(read = false)
    }
  }

  private suspend fun <T> operation(block: suspend () -> T): T {
    synchronized(lock) { failure?.let { throw it } }
    return try {
      block()
    } catch (error: QuicFailure) {
      val mapped = ExchangeException(error.code, error.message.orEmpty(), error)
      terminate(mapped)
      throw mapped
    } catch (error: ExchangeException) {
      terminate(error)
      throw error
    } catch (cancelled: CancellationException) {
      reset(TransportErrorCode.ERROR_CANCELLED)
      throw cancelled
    }
  }

  private fun finish(read: Boolean) {
    val done = synchronized(lock) {
      if (read) eof = true else fin = true
      if (ended || !eof || !fin) return
      ended = true
      true
    }
    if (done) {
      reader.close()
      runCatching { stream.close() }
      release()
    }
  }

  fun remoteFinished(): Boolean = synchronized(lock) { eof }

  override fun reset(code: TransportErrorCode) = terminate(ExchangeException(code, "Pipe $name reset"))

  private fun terminate(cause: ExchangeException) {
    synchronized(lock) {
      if (ended) return
      ended = true
      failure = cause
    }
    stream.reject(cause)
    if (reading.tryLock()) {
      try {
        reader.close()
      } finally {
        reading.unlock()
      }
    }
    release()
  }

  override fun close() = reset(TransportErrorCode.ERROR_CANCELLED)
}
