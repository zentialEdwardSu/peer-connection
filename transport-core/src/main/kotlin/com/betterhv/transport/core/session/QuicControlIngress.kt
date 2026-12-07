
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import java.nio.ByteBuffer

/** Classifies ordered Stream 0 bytes before the adapter retains them. A rejected claim commits no parse state. */
internal class QuicControlIngress(
  expectType: Boolean,
  private val reserve: (header: Int, control: Int, application: Int) -> AutoCloseable,
) {
  private data class Cursor(
    var typePending: Boolean,
    var op: QuicOp? = null,
    var lengthBytes: Int = 0,
    var lengthWidth: Int = 0,
    var length: Long = 0,
    var remaining: Int = 0,
  )

  private var cursor = Cursor(expectType)

  @Synchronized
  fun claim(bytes: ByteBuffer): AutoCloseable {
    val current = cursor.copy()
    val input = bytes.duplicate()
    var header = 0
    var control = 0
    var application = 0
    while (input.hasRemaining()) {
      if (current.remaining != 0) {
        val count = minOf(current.remaining, input.remaining())
        if (current.op == QuicOp.NOTIFY) application += count else control += count
        input.position(input.position() + count)
        current.remaining -= count
        if (current.remaining == 0) current.op = null
      } else {
        header++
        readHeader(current, input.get().toInt() and 255)
      }
    }
    val credit = reserve(header, control, application)
    cursor = current
    return credit
  }

  private fun readHeader(current: Cursor, byte: Int) {
    if (current.typePending) {
      if (byte != QUIC_CONTROL) quicMismatch("Invalid control stream type")
      current.typePending = false
      return
    }
    val op = current.op
    if (op == null) {
      current.op = QuicOp.entries.firstOrNull { it.value == byte } ?: quicMismatch("Invalid QUIC control opcode")
      current.lengthWidth = 0
      return
    }
    if (current.lengthWidth == 0) {
      current.lengthWidth = 1 shl (byte shr 6)
      current.lengthBytes = current.lengthWidth - 1
      current.length = (byte and 63).toLong()
    } else {
      current.length = (current.length shl 8) or byte.toLong()
      current.lengthBytes--
    }
    if (current.lengthBytes != 0) return
    val length = current.length
    if (quicNumber(length).size != current.lengthWidth || length < op.minSize) {
      quicMismatch("Invalid control body length")
    }
    if (length > op.maxSize) {
      if (op == QuicOp.NOTIFY) quicFailure(TransportErrorCode.ERROR_MESSAGE_TOO_LARGE, "QUIC notification too large")
      quicMismatch("Invalid control body length")
    }
    current.remaining = length.toInt()
    if (current.remaining == 0) current.op = null
  }
}
