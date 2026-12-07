
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.spi.DEFAULT_QUIC_ALPN
import com.betterhv.transport.core.spi.QuicFlowControlledPort
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull
import java.nio.ByteBuffer

/** Deterministic duplex adapter fixture with queued receive credit and ABI event ordering. */
internal class PairedQuicPort(val clientPin: ByteArray, val serverPin: ByteArray) {
  private val lock = Any()
  val client = Port(true)
  val server = Port(false)

  private class Bytes(val data: ByteArray, val charge: AutoCloseable) {
    var offset = 0
  }

  private class Send(val id: Long, val stream: Long, val bytes: ByteArray)

  private class Direction {
    val bytes = ArrayDeque<Bytes>()
    var fin = false

    fun discard() {
      while (bytes.isNotEmpty()) bytes.removeFirst().charge.close()
    }
  }

  internal inner class Port(private val dialer: Boolean) : QuicFlowControlledPort {
    private val events = Channel<ByteArray>(256)
    private val inbound = mutableMapOf<Long, Direction>()
    private val pendingSends = mutableMapOf<Long, Send>()
    private var nextStream = if (dialer) 0L else 1L
    private var stopped = false
    private var reserve: ((Long, Int) -> AutoCloseable)? = null
    private lateinit var reserveControl: (ByteBuffer) -> AutoCloseable
    var observeControlRead: () -> Unit = {}
    private var heldSend: CompletableDeferred<() -> Unit>? = null

    fun holdNextBusinessSend(): CompletableDeferred<() -> Unit> = synchronized(lock) {
      check(heldSend == null)
      CompletableDeferred<() -> Unit>().also { heldSend = it }
    }
    private val other: Port get() = if (dialer) server else client
    private val connectionParent get() = if (dialer) 1L else 2L

    override fun installReceiveBudget(reserve: (Long, Int) -> AutoCloseable) = synchronized(lock) {
      this.reserve = reserve
    }

    override fun installControlReceiveBudget(reserve: (ByteBuffer) -> AutoCloseable) = synchronized(lock) {
      reserveControl = reserve
    }

    fun injectControl(vararg chunks: ByteArray) = synchronized(lock) {
      for (chunk in chunks) queueBytes(10, chunk)
    }

    private fun queueBytes(handle: Long, payload: ByteArray) {
      val charge = if (handle == 10L) reserveControl(ByteBuffer.wrap(payload)) else
        checkNotNull(reserve)(handle - 10, payload.size)
      checkNotNull(inbound[handle]).bytes += Bytes(payload.copyOf(), charge)
      emit(5, 0, handle, 3)
    }

    override fun submitPipeAccept(requestId: Long, stream: Long): Int = synchronized(lock) {
      if (inbound[stream]?.bytes?.isNotEmpty() != false) return 14
      submit(requestId, 6, stream, byteArrayOf(0))
    }

    override fun submit(requestId: Long, op: Int, target: Long, payload: ByteArray): Int = synchronized(lock) {
      if (stopped) return 7
      when (op) {
        1 -> ok(requestId, 1, 0, blob(byteArrayOf(0x30, 0)) + if (dialer) clientPin else serverPin)
        2 -> ok(requestId, 2, 1, blob(byteArrayOf(127, 0, 0, 1)) + byteArrayOf(0xe7.toByte(), 0x23))
        3 -> ok(requestId, target, parent(target))
        4 -> {
          other.emit(3, 0, 3, 2, tls(clientPin))
          ok(requestId, 3, 1, tls(serverPin))
        }
        5 -> {
          val physical = nextStream
          val handle = physical + 10
          nextStream += 4
          inbound[handle] = Direction()
          other.inbound[handle] = Direction()
          ok(requestId, handle, 3, quicLong(physical))
          other.emit(4, 0, handle, 3, quicLong(physical) + byteArrayOf(1))
        }
        6 -> {
          if (target !in other.inbound || other.reserve == null) return 7
          val send = Send(requestId, target, payload.copyOf())
          if (!deliver(send)) {
            check(pendingSends.putIfAbsent(target, send) == null)
          }
        }
        7 -> {
          other.inbound[target]?.fin = true
          other.emit(6, 0, target, 3)
          ok(requestId, target, 3)
        }
        8 -> {
          cancelPending(target)
          other.cancelPending(target)
          inbound[target]?.discard()
          other.inbound[target]?.discard()
          other.emit(7, 0, target, 3, payload, 2, 19)
          ok(requestId, target, 3)
        }
        9 -> {
          if (target == 3L) {
            other.emit(9, 0, 3, other.connectionParent, payload, 2, 0)
          } else {
            other.cancelPending(target)
            inbound.remove(target)?.discard()
          }
          ok(requestId, target, parent(target))
        }
        else -> return 14
      }
      0
    }

    private fun parent(handle: Long): Long = when (handle) {
      1L -> 0L
      2L -> 1L
      3L -> connectionParent
      else -> 3L
    }

    private fun ok(request: Long, handle: Long, parent: Long, body: ByteArray = ByteArray(0)) =
      emit(1, request, handle, parent, body)

    private fun emit(
      kind: Int, request: Long, handle: Long, parent: Long, body: ByteArray = ByteArray(0),
      domain: Int = 0, status: Int = 0,
    ) {
      if (!stopped) {
        val payload = quicBuffer(ByteArray(40 + body.size)).putInt(40 + body.size).putShort(1).putShort(kind.toShort())
          .putLong(request).putLong(handle).putLong(parent).putInt(domain).putInt(status).put(body).array()
        check(events.trySend(payload).isSuccess)
      }
    }

    private fun deliver(send: Send): Boolean {
      try {
        other.queueBytes(send.stream, send.bytes)
      } catch (error: ExchangeException) {
        if (error.code == TransportErrorCode.ERROR_RESOURCE_EXHAUSTED) return false
        throw error
      }
      val pending = heldSend
      if (send.stream != 10L && pending != null) {
        heldSend = null
        pending.complete { synchronized(lock) { ok(send.id, send.stream, 3) } }
      } else ok(send.id, send.stream, 3)
      return true
    }

    private fun cancelPending(handle: Long) {
      val send = pendingSends.remove(handle) ?: return
      emit(2, send.id, handle, 3, quicLong(19), 1, 19)
    }

    private fun retryPending() {
      val sends = pendingSends.values.iterator()
      while (sends.hasNext()) {
        val send = sends.next()
        if (deliver(send)) sends.remove()
      }
    }

    override suspend fun nextEvent(timeoutMs: Int): ByteArray? {
      val event = withTimeoutOrNull(timeoutMs.toLong()) { events.receiveCatching().getOrNull() }
      if (event == null) synchronized(lock) { if (!stopped) retryPending() }
      return event
    }

    override fun read(stream: Long, dst: ByteArray, capacity: Int): Int = synchronized(lock) {
      val input = checkNotNull(inbound[stream])
      val next = input.bytes.firstOrNull()
      if (next == null) {
        if (input.fin) return 0
        throw TransportException(TransportErrorCode.ERROR_STALLED, "No data")
      }
      if (stream == 10L) observeControlRead()
      val length = minOf(capacity, next.data.size - next.offset)
      next.data.copyInto(dst, 0, next.offset, next.offset + length)
      next.offset += length
      if (next.offset == next.data.size) {
        input.bytes.removeFirst().charge.close()
        other.retryPending()
      }
      length
    }

    override fun close() = synchronized(lock) {
      stopped = true
      inbound.values.forEach(Direction::discard)
      inbound.clear()
      pendingSends.clear()
      events.cancel()
    }

    private fun blob(bytes: ByteArray) = quicBuffer(ByteArray(4 + bytes.size)).putInt(bytes.size).put(bytes).array()

    private fun tls(pin: ByteArray) = pin + blob(DEFAULT_QUIC_ALPN.encodeToByteArray())
  }
}
