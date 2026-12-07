
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.spi.QuicFailure
import com.betterhv.transport.core.spi.QuicFailureDomain
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

internal class QuicControl(
  private val stream: TransportStream,
  private val reader: QuicReader,
  private val random: (Int) -> ByteArray = TransportCrypto::randomBytes,
  private val reserveNotificationCopy: ((Int) -> AutoCloseable)? = null,
) {
  @Volatile private var sent: QuicOp? = null
  @Volatile private var received: QuicOp? = null
  private val sendLock = Mutex()
  private var writeFailure: Throwable? = null
  private val probeLock = Mutex()
  private val challengeLock = Any()
  private var pending: Pair<ByteArray, CompletableDeferred<Unit>>? = null

  fun progress(): String = "sent=$sent received=$received"

  suspend fun send(op: QuicOp, body: ByteArray, onStart: () -> Unit = {}) = sendLock.withLock {
    writeFailure?.let { throw it }
    onStart()
    sent = op
    val header = byteArrayOf(op.value.toByte()) + quicNumber(body.size.toLong())
    try {
      if (op == QuicOp.NOTIFY) {
        stream.writeChunks(header)
        stream.writeChunks(body, application = true, reserve = reserveNotificationCopy)
      } else {
        stream.writeChunks(header + body)
      }
    } catch (error: Exception) {
      writeFailure = error
      throw error
    }
  }

  suspend fun expect(expected: QuicOp): ByteArray {
    val actual = next()
    if (actual != expected) quicMismatch("Unexpected QUIC control opcode")
    return reader.controlBody(actual)
  }

  suspend fun body(op: QuicOp): ByteArray = reader.controlBody(op)

  suspend fun bodySize(op: QuicOp, limit: Int): Int = reader.controlSize(op, limit)

  suspend fun readBytes(length: Int): ByteArray = reader.bytes(length, application = true)

  suspend fun next(): QuicOp {
    val op = reader.opcode()
    received = op
    if (op == QuicOp.ABORT) {
      val reason = reader.size(8)
      val code = reader.number()
      if (code !in 1..28 || quicNumber(code).size != reason) quicMismatch("Invalid QUIC abort")
      throw QuicFailure(QuicFailureDomain.APPLICATION, code, "QUIC candidate aborted")
    }
    return op
  }

  suspend fun probeBeforeCommit(challenge: ByteArray) = coroutineScope {
    val pingSend = async { send(QuicOp.PING, challenge) }
    var ping = false
    var pong = false
    while (!ping || !pong) {
      when (next()) {
        QuicOp.PING -> {
          if (ping) quicMismatch("Duplicate QUIC attach probe")
          send(QuicOp.PONG, reader.controlBody(QuicOp.PING))
          ping = true
        }
        QuicOp.PONG -> {
          if (pong || !challenge.contentEquals(reader.controlBody(QuicOp.PONG))) quicAuthenticationFailed()
          pong = true
        }
        else -> quicMismatch("Expected QUIC attach probe")
      }
    }
    pingSend.await()
  }

  suspend fun probe(timeoutMillis: Long): Boolean = withTimeoutOrNull(timeoutMillis) {
    probeLock.withLock {
      val challenge = random(16)
      val result = CompletableDeferred<Unit>()
      synchronized(challengeLock) { pending = challenge to result }
      try {
        send(QuicOp.PING, challenge)
        result.await()
        true
      } finally {
        synchronized(challengeLock) { pending = null }
      }
    }
  } ?: false

  suspend fun handle(op: QuicOp): Unit = when (op) {
    QuicOp.PING -> send(QuicOp.PONG, reader.controlBody(op))
    QuicOp.PONG -> {
      val response = reader.controlBody(op)
      synchronized(challengeLock) {
        pending?.let { (challenge, result) ->
          if (!challenge.contentEquals(response)) quicAuthenticationFailed()
          result.complete(Unit)
        }
      }
    }
    else -> quicMismatch("Unexpected opcode on ready QUIC link")
  }

  fun releaseInput() = reader.close()

  fun close() {
    synchronized(challengeLock) {
      pending?.second?.completeExceptionally(
        ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC control stream closed"),
      )
    }
  }
}
