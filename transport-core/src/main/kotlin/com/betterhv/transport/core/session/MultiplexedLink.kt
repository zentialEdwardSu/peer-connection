
package com.betterhv.transport.core.session

import com.betterhv.transport.core.spi.QuicTlsResult
import kotlinx.coroutines.flow.StateFlow

internal interface MultiplexedLink : AutoCloseable {
  val route: LinkRoute
  val state: StateFlow<LinkState>
  val client: Boolean
  val tls: QuicTlsResult
  /** Engine send/receive buffers use the same accountant as the Kotlin parsers and queues. */
  fun configureBudget(budget: QuicBudget)
  fun ready()
  suspend fun openStream(): TransportStream
  suspend fun acceptStream(): TransportStream?
  fun close(code: Long)
  override fun close() = close(0)
}

internal interface TransportStream : AutoCloseable {
  val streamId: Long
  val maxChunkBytes: Int
  suspend fun write(bytes: ByteArray)
  suspend fun writeApplication(bytes: ByteArray) = write(bytes)
  suspend fun read(): ByteArray?
  suspend fun readChunk(): QuicChunk? = read()?.let { QuicChunk(it) }
  suspend fun readControlChunk(capacity: Int, application: Boolean): QuicChunk? = readChunk()
  /** Reject if payload already arrived beyond the consumed name, otherwise queue Accept atomically. */
  suspend fun acceptPipe(): Unit = quicMismatch("Transport has no atomic pipe admission")
  suspend fun closeWrite()
  fun reset(code: Long)
  /** Release local ownership, preserving already submitted FIN and bytes. */
  override fun close()
}

internal class QuicChunk(val bytes: ByteArray, val reservation: AutoCloseable? = null) : AutoCloseable {
  override fun close() { reservation?.close() }
}
