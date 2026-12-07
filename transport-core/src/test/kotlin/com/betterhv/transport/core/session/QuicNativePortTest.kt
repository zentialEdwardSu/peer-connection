
package com.betterhv.transport.core.session

import com.betterhv.transport.core.spi.DEFAULT_QUIC_ALPN
import com.betterhv.transport.core.spi.QuicFlowControlledPort
import com.betterhv.transport.core.spi.QuicEngineProvider
import com.betterhv.transport.core.spi.QuicInterfaceLease
import com.betterhv.transport.core.spi.QuicPeerTrust
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.test.assertFalse
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.spi.QuicFailure

class QuicNativePortTest {
  @Test
  fun commandAndCallbackAdapterConsumesIndependentPortInBothRoles() = runBlocking {
    withTimeout(3000) {
      for (dialer in listOf(false, true)) {
        val port = Port(dialer)
        val platform = if (dialer) QuicInterfaceLease.Platform.ANDROID_NETWORK else
          QuicInterfaceLease.Platform.WINDOWS_LUID
        val lease = QuicInterfaceLease(platform, 43, 0x100000000, 9, InetAddress.getByName("127.0.0.1"))
        val trust = QuicPeerTrust(byteArrayOf(0x30, 0), port.pin, DEFAULT_QUIC_ALPN)
        QuicNativeAttempt(QuicEngineProvider { port }, this, lease, dialer).use { attempt ->
          assertContentEquals(port.pin, attempt.identity().spkiSha256)
          val endpoint = if (dialer) InetSocketAddress(lease.localAddress, 9191) else {
            assertEquals(9191, attempt.reserveListener(DEFAULT_QUIC_ALPN).port)
            null
          }
          attempt.configure(trust, 8, 4L * 1024 * 1024)
          if (!dialer) port.accept()
          val route = LinkRoute(1, 1, "quic", LinkMedium.LAN, LinkCarrier.QUIC, null)
          val link = attempt.connect(route, endpoint)
          val routeBytes = quicBuffer(port.commands.first { it.first == if (dialer) 4 else 2 }.second)
          assertEquals(if (dialer) 2 else 1, routeBytes.get().toInt())
          assertEquals(43L, routeBytes.long)
          assertEquals(0x100000000L, routeBytes.long)
          assertEquals(9, routeBytes.int)
          link.configureBudget(QuicBudget(8, 4L * 1024 * 1024))
          val stream = link.openStream()
          assertEquals(if (dialer) 4L else 1L, stream.streamId)
          stream.write(byteArrayOf(1, 2, 3))
          port.signal(5, 21, 20)
          assertContentEquals(byteArrayOf(1, 2, 3), stream.read())
          port.signal(6, 21, 20)
          assertNull(stream.read())
          stream.closeWrite()
          val remoteId = if (dialer) 1L else 4L
          port.signal(4, 22, 20, quicLong(remoteId) + byteArrayOf(1))
          val incoming = checkNotNull(link.acceptStream())
          assertEquals(remoteId, incoming.streamId)
          incoming.reset(19)
          link.close()
        }
      }
    }
  }

  @Test
  fun normalFinAndCloseDrainBeforeEofAndIgnoreLateReadability() = runBlocking {
    withTimeout(3000) {
      val port = Port(true)
      native(port).use { attempt ->
        val link = connect(attempt, port)
        val stream = link.openStream()
        stream.write(byteArrayOf(1, 2, 3))
        port.signal(6, 21, 20)
        port.signal(9, 21, 20)
        assertContentEquals(byteArrayOf(1, 2, 3), stream.read())
        assertNull(stream.read())
        assertNull(stream.read())
        stream.close()
        port.releaseSeen.await()
        port.signal(5, 21, 20)
        port.signal(4, 22, 20, quicLong(1) + byteArrayOf(1))
        assertEquals(1L, checkNotNull(link.acceptStream()).streamId)
        assertEquals(1, link.liveStreams())
        port.signal(9, 20, 11, quicLong(0), domain = 2)
        assertNull(link.acceptStream())
        port.closed.await()
      }
    }
  }

  @Test
  fun releasedHandleCannotReenterAcceptQueueAndOpenRepliesMayReorder() = runBlocking {
    withTimeout(3000) {
      val port = Port(true)
      native(port).use { attempt ->
        val budget = QuicBudget(8, 4096)
        val link = connect(attempt, port, budget)
        port.holdOpen = true
        val first = async(start = CoroutineStart.UNDISPATCHED) { link.openStream() }
        val firstReply = port.openPending.receive()
        val second = async(start = CoroutineStart.UNDISPATCHED) { link.openStream() }
        val secondReply = port.openPending.receive()
        port.events.send(secondReply)
        assertEquals(8L, second.await().streamId)
        assertFalse(first.isCompleted)
        port.events.send(firstReply)
        val retired = first.await()
        assertEquals(4L, retired.streamId)
        retired.close()
        port.releaseSeen.await()
        // Events are consumed in FIFO order after the RELEASE OK already queued by the port.
        port.signal(4, 21, 20, quicLong(1) + byteArrayOf(1))
        port.signal(5, 21, 20)
        port.signal(4, 23, 20, quicLong(5) + byteArrayOf(1))
        link.acceptStream().use { assertEquals(5L, it?.streamId) }
        assertNull(withTimeoutOrNull(50) { link.acceptStream() })
        assertEquals(1, link.liveStreams())
        assertEquals(2, port.commands.count { it.first == 9 })
        assertEquals(0L, budget.usage().second)
        second.await().close()
      }
    }
  }

  @Test
  fun directStreamOrdersDelayedSendAndSharesFinAcrossConcurrentClosers() = runBlocking {
    withTimeout(3000) {
      val port = Port(true).apply { holdSend = true }
      native(port).use { attempt ->
        val link = connect(attempt, port)
        val stream = link.openStream()
        val data = byteArrayOf(7, 8, 9)
        val sending = async { stream.write(data) }
        val delayed = port.sendPending.await()
        val first = async(start = CoroutineStart.UNDISPATCHED) { stream.closeWrite() }
        val second = async(start = CoroutineStart.UNDISPATCHED) { stream.closeWrite() }
        assertEquals(listOf(6), port.commands.map { it.first }.filter { it in 6..7 })
        assertFalse(first.isCompleted)
        assertFalse(second.isCompleted)
        port.events.send(delayed)
        sending.await()
        first.await()
        second.await()
        stream.closeWrite()
        assertEquals(listOf(6, 7), port.commands.map { it.first }.filter { it in 6..7 })
        assertEquals(TransportErrorCode.ERROR_STREAM_RESET, assertFailsWith<ExchangeException> {
          stream.write(data)
        }.code)
        assertEquals(1, port.commands.count { it.first == 6 })
        port.signal(5, 21, 20)
        assertContentEquals(data, stream.read())
        port.signal(6, 21, 20)
        assertNull(stream.read())
        assertNull(stream.read())
        stream.close()
      }
    }
  }

  @Test
  fun resetZeroAndUnknownCodeWakeWritersWithoutLosingLateSendCredit() = runBlocking {
    withTimeout(4000) {
      for (code in listOf(0L, (1L shl 62) - 1)) {
        val port = Port(true).apply { holdSend = true }
        native(port).use { attempt ->
          val budget = QuicBudget(8, 4096)
          val link = connect(attempt, port, budget)
          val stream = link.openStream()
          val writer = async { runCatching { stream.write(ByteArray(25)) } }
          val completion = port.sendPending.await()
          val before = budget.usage().second
          assertTrue(before >= 25)
          port.signal(7, 21, 20, quicLong(code), domain = 2, status = 19)
          val error = writer.await().exceptionOrNull() as QuicFailure
          assertEquals(code, error.rawCode)
          assertEquals(TransportErrorCode.ERROR_STREAM_RESET, error.code)
          assertEquals(before, budget.usage().second)
          stream.close()
          port.releaseSeen.await()
          assertTrue(port.events.trySend(completion).isSuccess)
          port.dropReceive()
          while (budget.usage().second != 0L || link.liveStreams() != 0) delay(1)
          assertEquals(25L, budget.peaks()["port-send-send"])
        }
      }
    }
  }

  @Test
  fun failedResetOrReleaseShutsDownEngineAndReclaimsHeldBytes() = runBlocking {
    withTimeout(4000) {
      for (op in listOf(8, 9)) {
        val port = Port(true).apply { rejectOp = op; holdSend = true }
        native(port).use { attempt ->
          val budget = QuicBudget(8, 4096)
          val link = connect(attempt, port, budget)
          val stream = link.openStream()
          val writer = async { runCatching { stream.write(ByteArray(9)) } }
          port.sendPending.await()
          if (op == 8) stream.reset(19) else stream.close()
          assertTrue(writer.await().isFailure)
          port.closed.await()
          while (budget.usage().second != 0L || link.liveStreams() != 0) delay(1)
          assertTrue(port.commands.any { it.first == op })
        }
      }
    }
  }

  @Test
  fun malformedAndDuplicateTerminalsCannotAuthenticateAConnection() = runBlocking {
    withTimeout(4000) {
      val variants = listOf("wrong handle", "OK with error", "short raw code", "duplicate")
      for (variant in variants) {
        val port = Port(true)
        native(port).use { attempt ->
          attempt.identity()
          val trust = QuicPeerTrust(byteArrayOf(0x30, 0), port.pin, DEFAULT_QUIC_ALPN)
          if (variant == "OK with error") {
            attempt.configure(trust, 8, 4096)
            port.resultHook = { op, event ->
              if (op == 4) listOf(event.copyOf().also { quicBuffer(it).putInt(36, 13) }) else listOf(event)
            }
            assertFailsWith<ExchangeException> { attempt.connect(route(), endpoint()) }
          } else {
            port.resultHook = { op, event ->
              if (op != 3) listOf(event) else when (variant) {
                "wrong handle" -> listOf(event.copyOf().also { quicBuffer(it).putLong(16, 99) })
                "short raw code" -> listOf(event.copyOf(44).also {
                  quicBuffer(it).putInt(0, 44).putShort(6, 2).putInt(32, 1).putInt(36, 13)
                })
                else -> listOf(event, event)
              }
            }
            if (variant == "duplicate") {
              runCatching { attempt.configure(trust, 8, 4096) }
              port.closed.await()
              assertTrue(runCatching { attempt.connect(route(), endpoint()) }.isFailure)
            } else {
              assertFailsWith<ExchangeException> { attempt.configure(trust, 8, 4096) }
              assertFailsWith<IllegalStateException> { attempt.connect(route(), endpoint()) }
            }
          }
          port.closed.await()
          assertFalse(port.commands.any { it.first == 5 })
        }
      }
    }
  }

  private fun endpoint() = InetSocketAddress(InetAddress.getLoopbackAddress(), 9191)

  private fun route() = LinkRoute(1, 1, "quic", LinkMedium.LAN, LinkCarrier.QUIC, null)

  private fun CoroutineScope.native(port: Port): QuicNativeAttempt {
    val lease = QuicInterfaceLease(QuicInterfaceLease.Platform.ANDROID_NETWORK, 1, 9, 0, endpoint().address)
    return QuicNativeAttempt(QuicEngineProvider { port }, this, lease, true)
  }

  private suspend fun connect(
    attempt: QuicNativeAttempt,
    port: Port,
    budget: QuicBudget = QuicBudget(8, 4096),
  ): QuicLink {
    attempt.identity()
    attempt.configure(QuicPeerTrust(byteArrayOf(0x30, 0), port.pin, DEFAULT_QUIC_ALPN), 8, 4096)
    return (attempt.connect(route(), endpoint()) as QuicLink).also { it.configureBudget(budget) }
  }

  private class Port(val dialer: Boolean) : QuicFlowControlledPort {
    val pin = ByteArray(32) { 17 }
    val events = Channel<ByteArray>(32)
    val closed = CompletableDeferred<Unit>()
    val releaseSeen = CompletableDeferred<Unit>()
    val sendPending = CompletableDeferred<ByteArray>()
    var holdSend = false
    var holdOpen = false
    private var opens = 0
    val openPending = Channel<ByteArray>(2)
    var rejectOp = 0
    var resultHook: (Int, ByteArray) -> List<ByteArray> = { _, event -> listOf(event) }
    val commands = CopyOnWriteArrayList<Pair<Int, ByteArray>>()
    private var sent = ByteArray(0)
    private var charge: AutoCloseable? = null
    private lateinit var reserve: (Long, Int) -> AutoCloseable
    val parents = mutableMapOf<Long, Long>()

    override fun installReceiveBudget(reserve: (Long, Int) -> AutoCloseable) {
      this.reserve = reserve
    }

    override fun installControlReceiveBudget(reserve: (java.nio.ByteBuffer) -> AutoCloseable) = Unit

    override fun submitPipeAccept(requestId: Long, stream: Long): Int =
      submit(requestId, 6, stream, byteArrayOf(0))

    fun accept() = signal(3, 20, 12, tls())

    fun signal(
      kind: Int, handle: Long, parent: Long, body: ByteArray = ByteArray(0), domain: Int = 0, status: Int = 0,
    ) {
      if (kind in 3..4) parents[handle] = parent
      val message = event(kind, 0, handle, parent, body)
      quicBuffer(message).putInt(32, domain).putInt(36, status)
      check(events.trySend(message).isSuccess)
    }

    override fun submit(requestId: Long, op: Int, target: Long, payload: ByteArray): Int {
      commands += op to payload.copyOf()
      if (op == rejectOp) return 13
      val (handle, body) = when (op) {
        1 -> 11L to (blob(byteArrayOf(0x30, 0)) + pin)
        2 -> 12L to (blob(byteArrayOf(127, 0, 0, 1)) + quicBuffer(ByteArray(2)).putShort(9191).array())
        4 -> 20L to tls()
        5 -> {
          val index = opens++
          (21L + index * 3) to quicLong((if (dialer) 4L else 1L) + index * 4)
        }
        6 -> {
          charge = reserve(if (dialer) 4 else 1, payload.size)
          sent = payload.copyOf()
          target to ByteArray(0)
        }
        else -> target to ByteArray(0)
      }
      val parent = if (op in setOf(1, 2, 4, 5)) target else checkNotNull(parents[target])
      parents[handle] = parent
      val message = event(1, requestId, handle, parent, body)
      if (holdOpen && op == 5) return if (openPending.trySend(message).isSuccess) 0 else 21
      if (holdSend && op == 6) {
        sendPending.complete(message)
        return 0
      }
      for (result in resultHook(op, message)) {
        if (!events.trySend(result).isSuccess) return 21
      }
      if (op == 9 && target == 21L) releaseSeen.complete(Unit)
      return 0
    }

    override suspend fun nextEvent(timeoutMs: Int): ByteArray? = events.receiveCatching().getOrNull()

    override fun read(stream: Long, dst: ByteArray, capacity: Int): Int {
      val bytes = sent
      sent = ByteArray(0)
      bytes.copyInto(dst)
      charge?.close()
      return bytes.size
    }

    fun dropReceive() {
      charge?.close()
    }

    override fun close() {
      dropReceive()
      events.cancel()
      closed.complete(Unit)
    }

    private fun tls(): ByteArray = pin + blob(DEFAULT_QUIC_ALPN.encodeToByteArray())

    private fun blob(bytes: ByteArray): ByteArray = quicBuffer(ByteArray(4 + bytes.size))
      .putInt(bytes.size).put(bytes).array()

    private fun event(kind: Int, request: Long, handle: Long, parent: Long, body: ByteArray): ByteArray =
      quicBuffer(ByteArray(40 + body.size)).putInt(40 + body.size).putShort(1).putShort(kind.toShort())
        .putLong(request).putLong(handle).putLong(parent).putInt(0).putInt(0).put(body).array()
  }
}
