
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.spi.MAX_QUIC_NUMBER

internal const val QUIC_CONTROL = 1
internal const val QUIC_EXCHANGE = 2
internal const val QUIC_PIPE = 3
internal const val QUIC_CHUNK = 16 * 1024
internal const val QUIC_FRAME_LIMIT = 65536

internal enum class QuicOp(val value: Int, val minSize: Int, val maxSize: Int = minSize) {
  INIT(1, 56),
  CHALLENGE(2, 64),
  PROVE(3, 32),
  VERIFIED(4, 32),
  PING(5, 16),
  PONG(6, 16),
  COMMIT(7, 32),
  COMMITTED(8, 32),
  NOTIFY(9, 0, QUIC_FRAME_LIMIT),
  ABORT(10, 1, 8),
}

internal fun quicNumber(value: Long): ByteArray {
  require(value in 0..MAX_QUIC_NUMBER)
  val size = when {
    value < (1L shl 6) -> 1
    value < (1L shl 14) -> 2
    value < (1L shl 30) -> 4
    else -> 8
  }
  return ByteArray(size) { index -> (value shr ((size - index - 1) * 8)).toByte() }.apply {
    this[0] = (this[0].toInt() or (Integer.numberOfTrailingZeros(size) shl 6)).toByte()
  }
}

internal class QuicReader(
  private val stream: TransportStream,
  val flow: Any? = null,
  private val control: Boolean = false,
  private val reserve: ((Int) -> AutoCloseable)? = null,
) : AutoCloseable {
  private var chunk = ByteArray(0)
  private var offset = 0
  private var reservation: AutoCloseable? = null

  fun buffered(): Boolean = offset < chunk.size

  private suspend fun fill(limit: Int = 1, application: Boolean = false): Boolean {
    if (buffered()) return true
    close()
    val next = if (control) stream.readControlChunk(limit, application) else stream.readChunk()
    if (next == null) return false
    if (next.bytes.isEmpty() || next.bytes.size > minOf(stream.maxChunkBytes, QUIC_CHUNK)) {
      next.close()
      quicMismatch("Invalid engine chunk")
    }
    reservation = next.reservation ?: reserve?.invoke(next.bytes.size)
    chunk = next.bytes
    return true
  }

  suspend fun byteOrEof(): Int? = if (fill()) chunk[offset++].toInt() and 255 else null

  suspend fun byte(): Int = byteOrEof() ?: quicMismatch("Truncated QUIC stream")

  suspend fun number(): Long = number(byte())

  suspend fun number(first: Int): Long {
    val size = 1 shl (first shr 6)
    var value = (first and 63).toLong()
    repeat(size - 1) { value = (value shl 8) or byte().toLong() }
    if (quicNumber(value).size != size) quicMismatch("Non-minimal QUIC integer")
    return value
  }

  suspend fun size(maximum: Int): Int = size(maximum, byte())

  suspend fun size(maximum: Int, first: Int): Int {
    val length = number(first)
    if (length > maximum) quicFailure(TransportErrorCode.ERROR_MESSAGE_TOO_LARGE, "QUIC body exceeds limit")
    return length.toInt()
  }

  suspend fun bytes(size: Int, application: Boolean = false): ByteArray {
    val result = ByteArray(size)
    var filled = 0
    while (filled < size) {
      if (!fill(size - filled, application)) quicMismatch("Truncated QUIC body")
      val count = minOf(size - filled, chunk.size - offset)
      chunk.copyInto(result, filled, offset, offset + count)
      offset += count
      filled += count
    }
    return result
  }

  suspend fun raw(): ByteArray? {
    if (!fill()) return null
    val result = if (offset == 0) chunk else reserve?.invoke(chunk.size - offset).use {
      chunk.copyOfRange(offset, chunk.size)
    }
    close()
    return result
  }

  override fun close() {
    reservation?.close()
    reservation = null
    chunk = ByteArray(0)
    offset = 0
  }

  suspend fun opcode(): QuicOp {
    val value = byte()
    return QuicOp.entries.firstOrNull { it.value == value } ?: quicMismatch("Invalid QUIC control opcode")
  }

  suspend fun controlBody(op: QuicOp, limit: Int = op.maxSize): ByteArray {
    return bytes(controlSize(op, limit))
  }

  suspend fun controlSize(op: QuicOp, limit: Int): Int {
    val size = number()
    if (size > minOf(op.maxSize, limit) && op == QuicOp.NOTIFY) {
      quicFailure(TransportErrorCode.ERROR_MESSAGE_TOO_LARGE, "QUIC notification exceeds limit")
    }
    if (size < op.minSize || size > minOf(op.maxSize, limit)) quicMismatch("Invalid QUIC control body length")
    return size.toInt()
  }
}

internal suspend fun TransportStream.writeChunks(
  bytes: ByteArray,
  application: Boolean = false,
  reserve: ((Int) -> AutoCloseable)? = null,
) {
  val limit = minOf(maxChunkBytes, QUIC_CHUNK)
  if (limit <= 0) quicMismatch("Invalid engine chunk limit")
  var offset = 0
  while (offset < bytes.size) {
    val size = minOf(bytes.size - offset, limit)
    if (offset == 0 && size == bytes.size) {
      writeChunk(bytes, application)
    } else {
      reserve?.invoke(size).use { writeChunk(bytes.copyOfRange(offset, offset + size), application) }
    }
    offset += size
  }
}

private suspend fun TransportStream.writeChunk(bytes: ByteArray, application: Boolean) {
  if (application) writeApplication(bytes) else write(bytes)
}

internal fun streamChunkLimit(encodedLimit: Int): Int {
  val payload = encodedLimit - 48
  if (payload <= 0) quicFailure(TransportErrorCode.ERROR_MESSAGE_TOO_LARGE, "No budget for stream-transfer frame")
  return payload.coerceAtMost(32 * 1024)
}

internal fun quicMismatch(message: String): Nothing =
  quicFailure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, message)

internal fun quicFailure(code: TransportErrorCode, message: String): Nothing = throw ExchangeException(code, message)
