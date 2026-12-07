
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.spi.QuicFailure
import com.betterhv.transport.core.spi.QuicFailureDomain
import java.nio.ByteBuffer
import java.nio.ByteOrder

internal enum class QuicCommand(val wire: Int) {
  NEW_ID(1), RESERVE_LISTENER(2), CONFIGURE(3), DIAL(4), OPEN_BIDI(5), SEND(6), FIN(7), RESET(8), RELEASE(9),
}

internal enum class QuicEventKind(val wire: Int) {
  OK(1), FAIL(2), ACCEPTED(3), STREAM(4), READABLE(5), PEER_FIN(6), PEER_RESET(7), PEER_STOP(8), CLOSED(9),
}

internal class QuicEngineEvent(
  val kind: QuicEventKind,
  val request: Long,
  val handle: Long,
  val parent: Long,
  val domain: Int,
  val status: Int,
  val body: ByteArray,
) {
  fun normalClose(): Boolean = kind == QuicEventKind.CLOSED && status == 0 &&
    (domain == 0 && body.isEmpty() || domain == 2 && body.size == 8 && quicBuffer(body).long == 0L)

  fun error(): Throwable {
    val rawCode = if (body.size == Long.SIZE_BYTES) quicBuffer(body).long else status.toLong()
    return when (domain) {
      0, 1 -> ExchangeException(TransportErrorCode.fromWireCode(status), "QUIC engine status $status")
      2 -> QuicFailure(QuicFailureDomain.APPLICATION, rawCode, "QUIC application error")
      3 -> QuicFailure(QuicFailureDomain.TRANSPORT, rawCode, "QUIC transport error")
      4 -> QuicFailure(QuicFailureDomain.TLS, rawCode, "QUIC TLS error")
      5 -> QuicFailure(QuicFailureDomain.OS, rawCode, "QUIC OS error")
      else -> QuicFailure(QuicFailureDomain.ENGINE, rawCode, "QUIC engine error")
    }
  }

  private fun validateResult() {
    when (kind) {
      QuicEventKind.OK, QuicEventKind.ACCEPTED, QuicEventKind.STREAM,
      QuicEventKind.READABLE, QuicEventKind.PEER_FIN ->
        if (domain != 0 || status != 0) quicMismatch("Success event carries an error")
      QuicEventKind.FAIL ->
        if (domain == 0 || status == 0 || body.size != 8) quicMismatch("Malformed QUIC failure")
      QuicEventKind.PEER_RESET, QuicEventKind.PEER_STOP ->
        if (domain != 2 || body.size != 8) quicMismatch("Malformed QUIC reset")
      QuicEventKind.CLOSED ->
        if (!normalClose() && (domain == 0 || body.size != 8)) quicMismatch("Malformed QUIC close")
    }
    if (domain == 2 && (body.size != 8 || quicBuffer(body).long !in 0..((1L shl 62) - 1))) {
      quicMismatch("Invalid QUIC application code")
    }
    if (kind in setOf(QuicEventKind.READABLE, QuicEventKind.PEER_FIN) && body.isNotEmpty()) {
      quicMismatch("Unexpected stream event body")
    }
  }

  fun checkTerminal(command: QuicCommand, target: Long, expectedParent: Long, creates: Boolean) {
    val expectedHandle = if (kind == QuicEventKind.OK && creates) handle > 0 && handle != target else handle == target
    if (!expectedHandle || parent != expectedParent) quicMismatch("QUIC response does not identify its request target")
    if (kind == QuicEventKind.FAIL) return
    val valid = when (command) {
      QuicCommand.NEW_ID -> validBlob(0, 2..4096, 32)
      QuicCommand.RESERVE_LISTENER -> validBlob(0, 4..4, 2) || validBlob(0, 16..16, 2)
      QuicCommand.DIAL -> validTlsBody()
      QuicCommand.OPEN_BIDI -> body.size == 8 && quicBuffer(body).long in 0..((1L shl 62) - 1)
      else -> body.isEmpty()
    }
    if (!valid) quicMismatch("Invalid QUIC command completion body")
  }

  fun validTlsBody(): Boolean = validBlob(32, 1..255, 0) && body.drop(36).all { it in 33..126 }

  private fun validBlob(offset: Int, sizes: IntRange, trailer: Int): Boolean =
    body.size >= offset + 4 && quicBuffer(body).getInt(offset) in sizes &&
      quicBuffer(body).getInt(offset) == body.size - offset - 4 - trailer

  companion object {
    fun decode(bytes: ByteArray): QuicEngineEvent {
      if (bytes.size !in 40..65576) quicMismatch("Invalid QUIC engine event size")
      val input = quicBuffer(bytes)
      if (input.int != bytes.size || input.short.toInt() != 1) quicMismatch("Invalid QUIC engine event header")
      val wire = input.short.toInt()
      val kind = QuicEventKind.entries.firstOrNull { it.wire == wire } ?: quicMismatch("Unknown QUIC engine event")
      val request = input.long
      val handle = input.long
      val parent = input.long
      val domain = input.int
      val status = input.int
      if (request < 0 || handle < 0 || parent < 0 || domain !in 0..6 || status !in 0..28 ||
        (kind in setOf(QuicEventKind.OK, QuicEventKind.FAIL)) != (request != 0L)
      ) quicMismatch("Invalid QUIC engine event metadata")
      val body = ByteArray(input.remaining()).also(input::get)
      val event = QuicEngineEvent(kind, request, handle, parent, domain, status, body)
      event.validateResult()
      return event
    }
  }
}

internal fun quicBuffer(bytes: ByteArray): ByteBuffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

internal fun quicLong(value: Long): ByteArray = quicBuffer(ByteArray(8)).putLong(value).array()
