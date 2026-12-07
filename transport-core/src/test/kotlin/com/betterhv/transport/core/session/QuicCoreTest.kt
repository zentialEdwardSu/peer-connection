
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.resume.MemoryByteSink
import com.betterhv.transport.core.resume.PayloadSource
import com.betterhv.transport.core.resume.receiveStream
import com.betterhv.transport.core.resume.sendStream
import com.betterhv.transport.core.spi.DEFAULT_QUIC_ALPN
import com.betterhv.transport.core.spi.MAX_QUIC_NUMBER
import com.betterhv.transport.core.spi.QuicEngineProvider
import com.betterhv.transport.core.spi.QuicFailure
import com.betterhv.transport.core.spi.QuicInterfaceLease
import com.betterhv.transport.core.spi.QuicFailureDomain
import com.betterhv.transport.core.spi.QuicPeerTrust
import com.betterhv.transport.core.spi.QuicTlsResult
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class QuicCoreTest {
  private val pinC = ByteArray(32) { 12 }
  private val pinS = ByteArray(32) { 34 }
  private val id = ByteArray(16) { 7 }
  private val codec = DefaultBinaryWireCodec
  private val markedCodec = object : WireCodec<BinaryFrame> by codec {
    override fun encodeFrame(frame: BinaryFrame): ByteArray = byteArrayOf(85) + codec.encodeFrame(frame)
    override fun decodeFrame(bytes: ByteArray): BinaryFrame {
      require(bytes.firstOrNull() == 85.toByte())
      return codec.decodeFrame(bytes.copyOfRange(1, bytes.size))
    }
  }

  @Test
  fun pipeExchangeAndNotifyContractOnBothBackends() = runBlocking {
    for (wire in listOf(codec, markedCodec)) for (backend in 0..2) fixture(backend == 1, wire = wire) { fixture ->
      if (backend == 2) fixture.startEngine()
      val a = fixture.client
      val b = fixture.server
      val request = BinaryFrame(64, byteArrayOf(1, 2, 3))
      val label = if (backend != 0) "quic" else PeerConnection.LABEL_LAN
      val left = async { a.open().use { assertContentEquals(request.payload, it.request(request).payload) } }
      val right = async { b.open().use { assertContentEquals(request.payload, it.request(request).payload) } }
      val pipe = async {
        a.openPipe("文件").use {
          assertEquals(label, it.linkLabel)
          it.write(ByteArray(32769) { index -> index.toByte() })
          it.closeWrite()
          it.closeWrite()
          assertContentEquals(ByteArray(32769) { index -> index.toByte() }, it.readAll())
          assertNull(it.read())
        }
      }
      awaitAll(left, right, pipe)
      val reversed = b.openPipe("x".repeat(128))
      reversed.use {
        it.write(byteArrayOf(9))
        it.closeWrite()
        assertContentEquals(byteArrayOf(9), it.readAll())
      }
      assertFailsWith<IllegalArgumentException> { a.openPipe("x".repeat(129)) }
      assertEquals(TransportErrorCode.ERROR_UNSUPPORTED_MODE, assertFailsWith<ExchangeException> {
        a.openPipe("missing")
      }.code)
      a.open().use {
        assertEquals(TransportErrorCode.ERROR_UNREACHABLE, assertFailsWith<ExchangeException> {
          it.request(BinaryFrame(65, byteArrayOf()))
        }.code)
      }
      a.notify(BinaryFrame(66, byteArrayOf(4)))
      a.notify(BinaryFrame(66, byteArrayOf(5)))
      assertEquals(listOf(4, 5), listOf(fixture.events.receive(), fixture.events.receive()))
      assertTrue(a.probe(2000))
    }
  }

  @Test
  fun lazyOpenAndHigherLogicalIdArrivingFirst() = runBlocking {
    fixture(true, reverse = true) { fixture ->
      val a = fixture.client
      val fake = checkNotNull(fixture.a)
      val before = fake.opened
      a.open().close()
      assertEquals(before, fake.opened)
      val first = a.open()
      assertEquals(TransportErrorCode.ERROR_STALLED, assertFailsWith<ExchangeException> { first.receive(5) }.code)
      assertEquals(before, fake.opened)
      val second = a.open()
      val request = BinaryFrame(64, byteArrayOf(9))
      second.use { assertContentEquals(request.payload, it.request(request).payload) }
      first.use { assertContentEquals(request.payload, it.request(request).payload) }
      val simultaneous = a.open()
      simultaneous.use {
        val sends = List(2) { async { simultaneous.send(request) } }
        sends.awaitAll()
        repeat(2) { assertContentEquals(request.payload, simultaneous.receive().payload) }
      }
      assertEquals(before + 3, fake.opened)
      fixture.waitForEmpty()
    }
  }

  @Test
  fun singleSlowPipeDoesNotBlockRpcOrControlAndResetWakesWriter() = runBlocking {
    fixture(true, fragmentBytes = 4096) { fixture ->
      val peer = fixture.client
      val pipe = peer.openPipe("slow")
      val writer = async { assertFailsWith<ExchangeException> { pipe.write(ByteArray(500_000)) }.code }
      fixture.slowEntered.await()
      val request = BinaryFrame(64, byteArrayOf(11))
      peer.open().use { assertContentEquals(request.payload, it.request(request, 2000).payload) }
      assertTrue(peer.probe(2000))
      assertFalse(writer.isCompleted)
      pipe.reset()
      assertEquals(TransportErrorCode.ERROR_STREAM_RESET, writer.await())
      fixture.releaseSlow.complete(Unit)
      fixture.waitForEmpty()
    }
  }

  @Test
  fun businessCanArriveBeforeCommittedWithoutEarlyDelivery() = runBlocking {
    fixture(false) { fixture ->
      val held = CompletableDeferred<suspend () -> Unit>()
      val upgrade = async { fixture.start(false, heldCommit = held) }
      val deliverCommit = held.await()
      fixture.server.links.first { "quic" in it }
      assertFalse(fixture.client.hasLink("quic"))
      val request = BinaryFrame(64, byteArrayOf(23))
      val sent = CompletableDeferred<Unit>()
      val rpc = async {
        fixture.server.open("quic").use {
          it.send(request)
          sent.complete(Unit)
          it.receive(2000)
        }
      }
      sent.await()
      checkNotNull(fixture.a).businessRead.await()
      assertFalse(rpc.isCompleted)
      assertEquals(0, fixture.serves.get())
      deliverCommit()
      upgrade.await().forEach { it.getOrThrow() }
      assertContentEquals(request.payload, rpc.await().payload)
    }
  }

  @Test
  fun asynchronousOpenCancellationAndConnectionLossFallBackToAuthenticatedRecord() = runBlocking {
    fixture(true) { fixture ->
      val peer = fixture.client
      val engine = checkNotNull(fixture.a)
      val gate = CompletableDeferred<Unit>()
      engine.openGate = gate
      val opening = peer.open()
      val work = async { runCatching { opening.send(BinaryFrame(64, byteArrayOf(7))) } }
      engine.openEntered.await()
      opening.close()
      gate.complete(Unit)
      assertTrue(work.await().isFailure)
      fixture.waitForEmpty()
      peer.closeLink("quic")
      assertEquals(listOf(PeerConnection.LABEL_LAN), peer.links.value)
      peer.open().use {
        assertContentEquals(byteArrayOf(2), it.request(BinaryFrame(64, byteArrayOf(2))).payload)
      }
      peer.closeLink(PeerConnection.LABEL_LAN)
      peer.awaitClosed()
    }
  }

  @Test
  fun revokedGenerationCannotConsumeOrPublishAfterControlBarriers() = runBlocking {
    for (reverse in listOf(false, true)) for (op in listOf(QuicOp.VERIFIED, QuicOp.COMMIT, QuicOp.COMMITTED)) {
      fixture(false) { fixture ->
        val blocked = CompletableDeferred<Unit>()
        val resume = CompletableDeferred<Unit>()
        val held = if (op == QuicOp.COMMITTED) CompletableDeferred<suspend () -> Unit>() else null
        val upgrade = async {
          fixture.start(reverse, heldCommit = held) { left, right ->
            val sender = if (op == QuicOp.COMMIT || (op == QuicOp.VERIFIED && reverse)) left else right
            sender.writeHook = { stream, bytes ->
              if (stream == 0L && bytes.size == 34 && bytes[0].toInt() == op.value && held == null) {
                blocked.complete(Unit)
                resume.await()
              }
            }
          }
        }
        val lateAck = if (held != null) held.await() else {
          blocked.await()
          null
        }
        val clientRoute = checkNotNull(fixture.a).route
        val retire = checkNotNull(fixture.client.disarmUpgrade(clientRoute.generation))
        assertEquals(UpgradeConnectionState.Active, fixture.client.upgradeState)
        // Deliver the held flight while the revoked candidate is still in the route table.
        if (lateAck != null) lateAck() else retire()
        resume.complete(Unit)
        assertTrue(upgrade.await().first().isFailure, "$op reverse=$reverse")
        retire()
        assertFalse(fixture.client.hasLink("quic"))
        withTimeout(2000) {
          while (fixture.client.quicControlUsage() != 0L || fixture.server.quicControlUsage() != 0L) yield()
        }
        assertEquals(0, fixture.serves.get())
        fixture.client.open().use {
          val value = BinaryFrame(64, byteArrayOf(45))
          assertContentEquals(value.payload, it.request(value).payload)
        }
        assertTrue(fixture.start(reverse).first().isFailure)
      }
    }
  }

  @Test
  fun identicalCommitIsAcknowledgedWithoutRepublishing() = runBlocking {
    fixture(false) { fixture ->
      val captured = CompletableDeferred<ByteArray>()
      fixture.start(false) { left, _ ->
        left.writeHook = { stream, bytes ->
          if (stream == 0L && bytes.size == 34 && bytes[0].toInt() == QuicOp.COMMIT.value) {
            captured.complete(bytes.copyOf())
          }
        }
      }.forEach { it.getOrThrow() }
      val left = checkNotNull(fixture.a)
      val right = checkNotNull(fixture.b)
      val duplicateAck = CompletableDeferred<Unit>()
      right.writeHook = { stream, bytes ->
        if (stream == 0L && bytes.size == 34 && bytes[0].toInt() == QuicOp.COMMITTED.value) {
          duplicateAck.complete(Unit)
        }
      }
      checkNotNull(left.controlSide).write(captured.await())
      duplicateAck.await()
      assertTrue(fixture.client.probe(2000))
      assertEquals(1, fixture.server.links.value.count { it == "quic" })
    }
  }

  @Test
  fun exchangeConflictsAcrossPhysicalStreamsAndLinksLeaveOriginalAlive() = runBlocking {
    fixture(true) { fixture ->
      val first = checkNotNull(fixture.a)
      val exchange = fixture.client.open("quic")
      val request = BinaryFrame(67, byteArrayOf(1, 2))
      exchange.use {
        it.send(request)
        fixture.activeRpc.await()
        fixture.start(false, label = "quic2", ticket = ByteArray(16) { 33 }).forEach { result -> result.getOrThrow() }
        for (fake in listOf(first, checkNotNull(fixture.a))) {
          val duplicate = fake.inject(100)
          duplicate.use { stream ->
            val payload = codec.encodeFrame(request)
            val header = byteArrayOf(2) + quicNumber(exchange.id.toLong()) + quicNumber(payload.size.toLong())
            stream.write(header + payload)
            assertEquals(14L, assertFailsWith<QuicFailure> { stream.read() }.rawCode)
          }
        }
        assertEquals(1, fixture.serves.get())
        fixture.finishRpc.complete(Unit)
        assertContentEquals(request.payload, exchange.receive().payload)
      }
      fixture.waitForEmpty()
      assertEquals(0, fixture.server.quicStreamCount())
    }
  }

  @Test
  fun failedExchangePreambleReclaimsPhysicalEntryAndBudgets() = runBlocking {
    fixture(true) { fixture ->
      val entered = CompletableDeferred<Unit>()
      val engine = checkNotNull(fixture.a)
      engine.writeHook = { stream, _ ->
        if (stream != 0L) {
          entered.complete(Unit)
          quicFailure(TransportErrorCode.ERROR_INTERNAL, "Injected preamble failure")
        }
      }
      fixture.client.open().use { exchange ->
        assertFailsWith<ExchangeException> { exchange.send(BinaryFrame(64)) }
        entered.await()
      }
      fixture.waitForEmpty()
      assertEquals(0, fixture.client.quicStreamCount())
      assertEquals(0, fixture.server.quicStreamCount())
    }
  }

  @Test
  fun smallMixedBudgetPreservesRpcAndProbeDuringSlowPipe() = runBlocking {
    fixture(false, budget = 4096) { fixture ->
      val ports = fixture.startEngine()
      val pipe = fixture.client.openPipe("slow", PeerConnection.LABEL_LAN)
      val writer = async { runCatching { pipe.write(ByteArray(8192)) } }
      fixture.slowEntered.await()
      withTimeout(2000) {
        while ((fixture.server.budgetPeaks()["record-receive"] ?: 0) == 0L) yield()
      }
      val quicPipe = fixture.client.openPipe("slow", "quic")
      val deferred = ports.client.holdNextBusinessSend()
      val portWriter = async { runCatching { quicPipe.write(ByteArray(128)) } }
      val completeSend = deferred.await()
      val frame = BinaryFrame(64, ByteArray(32) { 7 })
      fixture.client.open("quic").use { assertContentEquals(frame.payload, it.request(frame).payload) }
      fixture.server.open("quic").use { assertContentEquals(frame.payload, it.request(frame).payload) }
      assertTrue(fixture.client.probe(2000))
      assertFalse(writer.isCompleted)
      assertFalse(portWriter.isCompleted)
      assertTrue(checkNotNull(fixture.client.budgetPeaks()["port-send-send"]) >= 128)
      for (peer in listOf(fixture.client, fixture.server)) {
        val peaks = peer.budgetPeaks()
        println("Mixed 4096-byte budget, initiator=${peer.session.initiator}: $peaks")
        assertTrue(checkNotNull(peaks["session"]) <= 4096)
        assertTrue(checkNotNull(peaks["stream"]) <= 1024)
        assertTrue(checkNotNull(peaks["bridge-rx-receive"]) > 0)
      }
      quicPipe.reset()
      assertTrue(portWriter.await().isFailure)
      completeSend()
      pipe.reset()
      assertTrue(writer.await().isFailure)
      fixture.releaseSlow.complete(Unit)
      fixture.waitForEmpty()
    }
  }

  @Test
  fun pairedPortChargesSplitAndCoalescedNotificationsWithoutConsumingControlCredit() = runBlocking {
    fixture(false, budget = 4096) { fixture ->
      val ports = fixture.startEngine()
      val entered = CompletableDeferred<Unit>()
      val consume = CompletableDeferred<Unit>()
      val received = kotlinx.coroutines.channels.Channel<Int>(2)
      fixture.notification = {
        entered.complete(Unit)
        consume.await()
        received.send(it.payload.first().toInt())
      }
      val overlap = CompletableDeferred<Map<String, Long>>()
      ports.server.observeControlRead = {
        val layers = fixture.server.budgetLayers()
        if (layers.keys.containsAll(listOf("port-rx-receive", "bridge-rx-receive", "notify-queue-receive"))) {
          overlap.complete(layers)
        }
      }
      val first = notifyBytes(ByteArray(211) { 11 })
      val second = notifyBytes(ByteArray(219) { 22 })
      // The first indication ends inside the varint. The final one straddles both bodies.
      ports.server.injectControl(
        first.copyOfRange(0, 2),
        first.copyOfRange(2, first.size - 20),
        first.copyOfRange(first.size - 20, first.size) + second,
      )
      entered.await()
      val concurrent = overlap.await()
      assertTrue(checkNotNull(concurrent["port-rx-receive"]) > 0)
      assertTrue(checkNotNull(concurrent["bridge-rx-receive"]) > 0)
      assertTrue(checkNotNull(concurrent["notify-queue-receive"]) >= 211)
      assertEquals(0L, concurrent["control-body-receive"])
      assertTrue(checkNotNull(concurrent["control-header"]) <= 6)
      assertEquals(21, assertFailsWith<ExchangeException> {
        ports.server.injectControl(notifyBytes(ByteArray(600)))
      }.code.wireCode)
      assertTrue(fixture.client.probe(2000))
      assertTrue(fixture.server.budgetPeaks()["session"]!! <= 4096)
      consume.complete(Unit)
      assertEquals(11, received.receive())
      assertEquals(22, received.receive())
      fixture.client.closeLink("quic")
      fixture.waitForEmpty()
      withTimeout(2000) { while (fixture.server.quicControlUsage() != 0L) yield() }
      println("NOTIFY concurrent credit $concurrent")
    }
  }

  @Test
  fun recordFallbackChargesQueuedNotificationsWhileItsWriterIsBlocked() = runBlocking {
    fixture(true, budget = 4096) { fixture ->
      fixture.client.closeLink("quic")
      val blocked = CompletableDeferred<Unit>()
      val release = CompletableDeferred<Unit>()
      fixture.recordSend = {
        blocked.complete(Unit)
        release.await()
      }
      val notice = BinaryFrame(66, byteArrayOf(31) + ByteArray(298) + byteArrayOf(1))
      val delivered = CompletableDeferred<Int>()
      fixture.notification = { delivered.complete(it.payload.first().toInt()) }
      assertTrue(fixture.client.notify(notice))
      blocked.await()
      val retained = fixture.client.quicUsage().second
      assertTrue(retained in 600..1024)
      repeat(12) { assertFalse(fixture.client.notify(notice)) }
      assertEquals(retained, fixture.client.quicUsage().second)
      fixture.client.closeLink(PeerConnection.LABEL_LAN)
      release.complete(Unit)
      assertFalse(delivered.isCompleted)
      fixture.waitForEmpty()
    }
  }

  @Test
  fun recordSendWaitsBeforeEncodingAndReclaimsCreditOnCancellationAndClose() = runBlocking {
    val encoded = java.util.concurrent.ConcurrentHashMap<Int, Int>()
    lateinit var peer: PeerConnection<BinaryFrame>
    val observedCodec = object : WireCodec<BinaryFrame> by codec {
      override fun encodeFrame(frame: BinaryFrame): ByteArray {
        if (frame.tag == 65) error("Injected encoder failure")
        val bytes = codec.encodeFrame(frame)
        if (frame.tag == 64) {
          val charge = checkNotNull(peer.budgetLayers()["record-send"])
          assertTrue(charge >= recordTestCharge(bytes.size))
          encoded[frame.payload.first().toInt()] = bytes.size
        }
        return bytes
      }
    }
    fixture(false, budget = 4096, wire = observedCodec) { fixture ->
      peer = fixture.client
      val first = peer.open()
      val second = peer.open()
      val third = peer.open()
      val next = peer.open()
      val entered = CompletableDeferred<Unit>()
      val resume = CompletableDeferred<Unit>()
      val delivered = kotlinx.coroutines.channels.Channel<Int>(4)
      fixture.rpc = { _, frame -> delivered.send(frame.payload.first().toInt()) }

      assertFailsWith<IllegalStateException> { first.send(BinaryFrame(65)) }
      assertEquals(21, assertFailsWith<ExchangeException> {
        first.send(BinaryFrame(66, ByteArray(600)))
      }.code.wireCode)
      assertEquals(0L, peer.quicUsage().second)

      fixture.recordSend = {
        entered.complete(Unit)
        resume.await()
      }
      fun frame(marker: Int) = BinaryFrame(64, ByteArray(300) { marker.toByte() })
      first.send(frame(1))
      entered.await()
      second.send(frame(2))

      val cancelledOnFlow = async(start = CoroutineStart.UNDISPATCHED) { first.send(frame(3)) }
      val closedOnFlow = async(start = CoroutineStart.UNDISPATCHED) { runCatching { first.send(frame(4)) } }
      val cancelledOnSession = async(start = CoroutineStart.UNDISPATCHED) { third.send(frame(5)) }
      val resumedOnSession = async(start = CoroutineStart.UNDISPATCHED) { next.send(frame(6)) }
      for (waiting in listOf(cancelledOnFlow, closedOnFlow, cancelledOnSession, resumedOnSession)) {
        assertFalse(waiting.isCompleted)
      }
      val observedCopies = encoded.toMap()
      assertEquals(mapOf(1 to 304, 2 to 304), observedCopies)
      val occupied = observedCopies.values.sumOf(::recordTestCharge)
      assertEquals(occupied.toLong(), peer.budgetLayers()["record-send"])
      assertEquals(occupied.toLong(), peer.quicUsage().second)
      assertTrue(occupied <= 2048)
      assertTrue(observedCopies.values.all { recordTestCharge(it) <= 1024 })

      cancelledOnFlow.cancelAndJoin()
      cancelledOnSession.cancelAndJoin()
      first.close()
      val closed = closedOnFlow.await().exceptionOrNull() as ExchangeException
      assertEquals(TransportErrorCode.ERROR_CONNECTION_REFUSED, closed.code)
      assertEquals(observedCopies, encoded.toMap())
      assertEquals(occupied.toLong(), peer.quicUsage().second)

      resume.complete(Unit)
      resumedOnSession.await()
      assertEquals(listOf(1, 2, 6), List(3) { delivered.receive() }.sorted())
      assertEquals(setOf(1, 2, 6), encoded.keys.toSet())
      second.close()
      third.close()
      next.close()
      fixture.waitForEmpty()
      assertNull(peer.budgetLayers()["record-send"])
      assertTrue(checkNotNull(peer.budgetPeaks()["send"]) <= 2048)
      assertTrue(checkNotNull(peer.budgetPeaks()["stream"]) <= 1024)
      println("Blocked Record writer: copies=$observedCopies retained=$occupied peaks=${peer.budgetPeaks()}")
    }
  }

  // The fixture uses 4096-byte records, so these observed payloads always use one fragment.
  private fun recordTestCharge(bytes: Int): Int = 2 * bytes + 16 + 64

  @Test
  fun streamTransferAdaptsToBothBackendsUnderSmallSharedBudget() = runBlocking {
    for (quic in listOf(false, true)) fixture(false, budget = 4096) { fixture ->
      if (quic) fixture.startEngine()
      val payload = ByteArray(12_000) { (it * 13).toByte() }
      val source = PayloadSource.of(payload)
      val sink = MemoryByteSink(payload.size)
      val received = CompletableDeferred<Long>()
      val next = AtomicInteger()
      fixture.rpc = { exchange, frame ->
        assertEquals(200, frame.tag)
        val count = exchange.receiveStream(sink, binaryStreamFrames, source.length, source.sha256)
        exchange.send(BinaryFrame(203, source.sha256))
        received.complete(count)
      }
      fixture.client.open().use {
        assertTrue(it.maxChunkBytes in 1..500)
        it.send(BinaryFrame(200))
        it.sendStream(source, binaryStreamFrames) { _, _ -> next.incrementAndGet() }
        val complete = it.receive()
        assertEquals(203, complete.tag)
        assertContentEquals(source.sha256, complete.payload)
      }
      assertTrue(next.get() > 2)
      assertEquals(source.length, received.await())
      assertContentEquals(payload, sink.bytes)
      fixture.waitForEmpty()
    }
  }

  @Test
  fun streamTransferFailsBeforeOpeningSourceWhenEnvelopeCannotFit() = runBlocking {
    for (quic in listOf(false, true)) fixture(quic, budget = 128) { fixture ->
      val opened = AtomicInteger()
      val source = PayloadSource(1, ByteArray(32)) {
        opened.incrementAndGet()
        byteArrayOf(1).inputStream()
      }
      fixture.client.open().use {
        assertEquals(18, assertFailsWith<ExchangeException> { it.sendStream(source, binaryStreamFrames) }.code.wireCode)
      }
      assertEquals(0, opened.get())
      fixture.waitForEmpty()
    }
  }

  @Test
  fun fullSlotClassifiersRemainBoundedWhileCommittedIsInFlight() = runBlocking {
    fixture(false) { fixture ->
      val slots = List(8) { fixture.client.open(PeerConnection.LABEL_LAN) }
      val held = CompletableDeferred<suspend () -> Unit>()
      val upgrade = async { fixture.start(false, heldCommit = held) }
      val deliver = held.await()
      val network = checkNotNull(fixture.b)
      val pipes = List(4) { network.inject(101L + 4 * it).also { it.write(pipeHeader()) } }
      withTimeout(2000) { while (fixture.client.quicIdentifyingCount() != 4) yield() }
      network.inject(117).use { assertExcessPipe(it) }
      assertEquals(4, fixture.client.quicIdentifyingCount())
      assertEquals(0, fixture.client.quicStreamCount())
      deliver()
      upgrade.await().forEach { it.getOrThrow() }
      pipes.forEach { it.use { assertQuotaReject(it) } }
      slots.forEach(Exchange<BinaryFrame>::close)
      assertEquals(0, fixture.handledPipes.get())
      fixture.waitForEmpty()
      withTimeout(2000) { while (fixture.client.quicIdentifyingCount() != 0) yield() }
    }
  }

  @Test
  fun fullSlotClassifiersStayOwnedThroughBlockedRejectAndFin() = runBlocking {
    fixture(true) { fixture ->
      val receiver = checkNotNull(fixture.b)
      val rejectGate = CompletableDeferred<Unit>()
      val finGate = CompletableDeferred<Unit>()
      val writes = AtomicInteger()
      val fins = AtomicInteger()
      receiver.writeHook = { stream, bytes ->
        if (stream in 100..112 && bytes.contentEquals(byteArrayOf(1, 21))) {
          writes.incrementAndGet()
          rejectGate.await()
        }
      }
      receiver.finHook = { stream ->
        if (stream in 100..112) {
          fins.incrementAndGet()
          finGate.await()
        }
      }
      val slots = List(8) { fixture.server.open("quic") }
      val network = checkNotNull(fixture.a)
      val pipes = List(4) { network.inject(100L + 4 * it).also { it.write(pipeHeader()) } }
      withTimeout(2000) { while (writes.get() != 4) yield() }
      network.inject(116).use { assertExcessPipe(it) }
      assertEquals(4, fixture.server.quicIdentifyingCount())
      assertEquals(4, fixture.server.quicStreamCount())
      rejectGate.complete(Unit)
      withTimeout(2000) { while (fins.get() != 4) yield() }
      network.inject(120).use { assertExcessPipe(it) }
      assertEquals(4, fixture.server.quicIdentifyingCount())
      assertEquals(4, fixture.server.quicStreamCount())
      val readers = pipes.map { QuicReader(it) }
      readers.forEach {
        assertEquals(1, it.byte())
        assertEquals(21L, it.number())
      }
      finGate.complete(Unit)
      readers.forEach { assertNull(it.byteOrEof()) }
      pipes.forEach(TransportStream::close)
      slots.forEach(Exchange<BinaryFrame>::close)
      fixture.waitForEmpty()
      assertEquals(0, fixture.server.quicIdentifyingCount())
      assertEquals(0, fixture.server.quicStreamCount())
      assertEquals(0, fixture.handledPipes.get())
    }
  }

  private fun notifyBytes(body: ByteArray): ByteArray {
    val payload = codec.encodeFrame(BinaryFrame(66, body))
    return byteArrayOf(9) + quicNumber(payload.size.toLong()) + payload
  }

  private fun pipeHeader(): ByteArray {
    val name = "文件".encodeToByteArray()
    return byteArrayOf(3, name.size.toByte()) + name
  }

  private suspend fun assertExcessPipe(stream: TransportStream) {
    runCatching { stream.write(pipeHeader()) }
    assertEquals(21L, assertFailsWith<QuicFailure> { stream.read() }.rawCode)
  }

  private suspend fun assertQuotaReject(stream: TransportStream) {
    val reader = QuicReader(stream)
    assertEquals(1, reader.byte())
    assertEquals(21L, reader.number())
    assertNull(reader.byteOrEof())
  }

  @Test
  fun notificationPartialWriteRetiresCarrierBeforeAnotherProbe() = runBlocking {
    for (writes in listOf(2, 3)) fixture(true) { fixture ->
      val engine = checkNotNull(fixture.a)
      val count = AtomicInteger()
      val partial = CompletableDeferred<Unit>()
      val error = CompletableDeferred<Unit>()
      engine.writeHook = { stream, _ ->
        if (stream == 0L && count.incrementAndGet() == writes) {
          partial.complete(Unit)
          error.await()
          quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "Injected submit error")
        }
      }
      val notification = async { fixture.client.notify(BinaryFrame(66, ByteArray(20000))) }
      partial.await()
      val probe = async(start = CoroutineStart.UNDISPATCHED) { fixture.client.probe(3000) }
      error.complete(Unit)
      assertFalse(notification.await())
      assertFalse(fixture.client.hasLink("quic"))
      assertTrue(probe.await())
      assertEquals(writes, count.get())
      assertEquals(null, fixture.events.tryReceive().getOrNull())
      fixture.waitForEmpty()
    }
  }

  @Test
  fun specifiedOriginalDrainsEvenAsTheOnlyOldRouteAndWithTheSameLabel() = runBlocking {
    for (fallback in listOf(false, true)) fixture(false) { fixture ->
      if (fallback) fixture.addFallback()
      val old = checkNotNull(fixture.client.pickLink(PeerConnection.LABEL_LAN))
      val request = BinaryFrame(67, byteArrayOf(6, 7))
      fixture.client.open(PeerConnection.LABEL_LAN).use { pending ->
        pending.send(request)
        fixture.activeRpc.await()
        fixture.start(false, label = PeerConnection.LABEL_LAN, replace = true).forEach { it.getOrThrow() }
        assertEquals(LinkState.Draining, old.state)
        assertTrue(fixture.client.isAttached(old))
        fixture.client.open(PeerConnection.LABEL_LAN).use { fresh ->
          val frame = BinaryFrame(64, byteArrayOf(13))
          assertContentEquals(frame.payload, fresh.request(frame).payload)
        }
        fixture.finishRpc.complete(Unit)
        assertContentEquals(request.payload, pending.receive().payload)
      }
      withTimeout(2000) { old.done.join() }
      assertFalse(fixture.client.isAttached(old))
      fixture.client.closeLink(PeerConnection.LABEL_LAN)
      if (fallback) {
        fixture.client.open().use {
          assertEquals(PeerConnection.LABEL_BLE, it.linkLabel)
          assertContentEquals(byteArrayOf(51), it.request(BinaryFrame(64, byteArrayOf(51))).payload)
        }
      } else fixture.client.awaitClosed()
    }
  }

  @Test
  fun pipeAdmissionChecksSeparateArrivalsAndRejectsQuotaWithFin() = runBlocking {
    fixture(true, fragmentBytes = 1) { fixture ->
      val left = checkNotNull(fixture.a)
      val right = checkNotNull(fixture.b)
      val name = "文件".encodeToByteArray()
      val header = byteArrayOf(3, name.size.toByte()) + name
      val slots = List(8) { fixture.server.open("quic") }
      try {
        left.inject(100).use {
          it.write(header)
          val reply = QuicReader(it)
          assertEquals(1, reply.byte())
          assertEquals(21L, reply.number())
          assertNull(reply.byteOrEof())
        }
      } finally {
        slots.forEach(Exchange<BinaryFrame>::close)
      }
      val queued = CompletableDeferred<Unit>()
      val allow = CompletableDeferred<Unit>()
      right.admissionHook = {
        queued.complete(Unit)
        allow.await()
      }
      left.inject(104).use {
        it.write(header)
        queued.await()
        it.write(byteArrayOf(13))
        allow.complete(Unit)
        assertEquals(14L, assertFailsWith<QuicFailure> { it.read() }.rawCode)
      }
      right.admissionHook = {}
      right.writeHook = { stream, bytes ->
        if (stream == 108L && bytes.contentEquals(byteArrayOf(0))) {
          quicFailure(TransportErrorCode.ERROR_INTERNAL, "Injected Accept submit error")
        }
      }
      left.inject(108).use {
        it.write(header)
        assertEquals(13L, assertFailsWith<QuicFailure> { it.read() }.rawCode)
      }
      assertEquals(0, fixture.handledPipes.get())
      fixture.waitForEmpty()
    }
  }

  @Test
  fun rejectsFourAuthenticationFailuresInBothPhysicalRoles() = runBlocking {
    for (reverse in listOf(false, true)) {
      for (fault in listOf("pin", "no-client-cert", "transcript", "alpn")) {
        fixture(false) { fixture ->
          val pair = fixture.start(reverse, fault)
          assertTrue(pair.all { it.isFailure }, fault)
          assertEquals(listOf(PeerConnection.LABEL_LAN), fixture.client.links.value, fault)
          assertEquals(0, fixture.serves.get(), fault)
          fixture.client.open().use {
            assertContentEquals(byteArrayOf(5), it.request(BinaryFrame(64, byteArrayOf(5))).payload)
          }
        }
      }
    }
  }

  @Test
  fun shortHeadersOutOfOrderAndStreamScopedErrors() = runBlocking {
    fixture(true, fragmentBytes = 1) { fixture ->
      val raw = checkNotNull(fixture.a)
      val badId = raw.inject(100)
      badId.write(byteArrayOf(2, 2))
      assertEquals(14, assertFailsWith<QuicFailure> { badId.read() }.rawCode.toInt())
      val nonMinimal = raw.inject(104)
      nonMinimal.write(byteArrayOf(2, 0x40, 1))
      assertEquals(14, assertFailsWith<QuicFailure> { nonMinimal.read() }.rawCode.toInt())
      val invalidName = raw.inject(108)
      invalidName.write(byteArrayOf(3, 1, 0xff.toByte()))
      assertEquals(14, assertFailsWith<QuicFailure> { invalidName.read() }.rawCode.toInt())
      val uni = raw.inject(110)
      assertEquals(14, assertFailsWith<QuicFailure> { uni.read() }.rawCode.toInt())
      val reject = raw.inject(112)
      reject.write(byteArrayOf(3, 1, 'z'.code.toByte()))
      val response = QuicReader(reject)
      assertEquals(1, response.byte())
      assertEquals(2L, response.number())
      assertNull(response.byteOrEof())
      val duplicated = raw.inject(116)
      duplicated.write(byteArrayOf(1))
      withTimeout(2000) {
        while (fixture.server.hasLink("quic")) delay(5)
      }
      assertTrue(fixture.server.hasLink(PeerConnection.LABEL_LAN))
    }
  }

  @Test
  fun literalTranscriptAndProofsInBothRolesAndOneShotGrant() {
    val caps = NegotiatedCapabilities(3, 8, 65536, 4L * 1024 * 1024, FEATURE_LINK_UPGRADE)
    val session = ProtocolSession("remote", 19, keys(), caps, true)
    val trust = QuicPeerTrust(byteArrayOf(0x30, 0), pinS, DEFAULT_QUIC_ALPN)
    val transcript = QuicAttachTranscript(
      session, "test-service", "binary", trust, id, pinC, pinS, List(6) { byteArrayOf(it.toByte()) },
    )
    val dialer = ByteArray(32) { 55 }
    val listener = ByteArray(32) { 89 }
    val bytes = transcript.bytes(true, dialer, listener)
    val expected = listOf(
      "706565722d7472616e73706f72742f717569632d6174746163682f310000000000000013",
      "0707070707070707070707070707070701000c746573742d73657276696365000662696e617279",
      "0010706565722d7472616e73706f72742f31",
      "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
      "2222222222222222222222222222222222222222222222222222222222222222",
      "6d394dc7af7c152dd7b2e68b787913b17709d563e91d0737efe5ffc742c8ae94",
      "3737373737373737373737373737373737373737373737373737373737373737",
      "5959595959595959595959595959595959595959595959595959595959595959",
    ).joinToString("")
    assertEquals(expected, bytes.hex())
    val forward = transcript.hash(true, dialer, listener)
    val reverse = transcript.hash(false, dialer, listener)
    assertEquals("e7971f25d7717a46c69ea695a1ca7dd466701efefa463deb1dee381b19cdc330", forward.hex())
    assertEquals("586a9fd8b3597db2e4bbb898e9ba886cebd3a22157d5ebdcb3b246a47d6bbcfe", reverse.hex())
    assertEquals(
      "ac94abe43ecd2f7476cf950ac364ab7c57e979eb19c3e46a5cc9797096af7beb",
      transcript.proof(true, QuicOp.PROVE, forward).hex(),
    )
    assertEquals(
      "14a71223ab4adb4c067db596361da64b2dc8c4e9bfb5af43457a446f297f6302",
      transcript.proof(false, QuicOp.CHALLENGE, reverse).hex(),
    )
    val grant = QuicAuthorization(transcript, 1, true) { 1000 }
    grant.claim()
    assertFailsWith<ExchangeException> { grant.claim() }
    grant.consume()
    assertFailsWith<ExchangeException> { grant.consume() }
  }

  @Test
  fun businessSlotsAreSharedWithRecordRoutes() = runBlocking {
    fixture(true) { fixture ->
      val peer = fixture.client
      val reservations = List(4) { peer.open(PeerConnection.LABEL_LAN) } + List(4) { peer.open("quic") }
      try {
        assertEquals(8 to 0L, peer.quicUsage())
        assertEquals(21, assertFailsWith<ExchangeException> { peer.open("quic") }.code.wireCode)
        assertEquals(21, assertFailsWith<ExchangeException> { peer.openPipe("文件") }.code.wireCode)
        assertEquals(21, assertFailsWith<ExchangeException> { peer.open(PeerConnection.LABEL_LAN) }.code.wireCode)
        assertTrue(peer.probe(1000))
      } finally {
        reservations.forEach(Exchange<BinaryFrame>::close)
      }
      fixture.waitForEmpty()
    }
  }

  @Test
  fun literalControlOpcodesAndCoalescedPipeAdmission() = runBlocking {
    val expected = listOf(
      "0138" to 56, "024040" to 64, "0320" to 32, "0420" to 32, "0510" to 16,
      "0610" to 16, "0720" to 32, "0820" to 32, "0900" to 0, "0a01" to 1,
    )
    val output = mutableListOf<ByteArray>()
    val writer = ChunkStream(emptyList(), output)
    val controller = QuicControl(writer, QuicReader(writer))
    for ((i, op) in QuicOp.entries.withIndex()) {
      controller.send(op, ByteArray(expected[i].second) { 11 })
    }
    val wire = output.fold(ByteArray(0)) { total, chunk -> total + chunk }
    val literal = expected.map { (prefix, count) ->
      prefix.hexBytes() + ByteArray(count) { 11 }
    }.fold(ByteArray(0), ByteArray::plus)
    assertContentEquals(literal, wire)
    val reader = QuicReader(ChunkStream(wire.map { byteArrayOf(it) }))
    for ((_, size) in expected) assertEquals(size, reader.controlBody(reader.opcode()).size)
    assertNull(reader.byteOrEof())
    val pipe = QuicReader(ChunkStream(listOf(byteArrayOf(0, 77, 66, 55))))
    assertEquals(0, pipe.byte())
    assertContentEquals(byteArrayOf(77, 66, 55), pipe.raw())
    assertNull(pipe.raw())
    val truncated = QuicReader(ChunkStream(listOf(byteArrayOf(0x40))))
    assertEquals(14, assertFailsWith<ExchangeException> { truncated.number() }.code.wireCode)
    val oversized = QuicReader(ChunkStream(listOf(byteArrayOf(0x40, 0x40))))
    assertEquals(18, assertFailsWith<ExchangeException> { oversized.size(63) }.code.wireCode)
  }

  @Test
  fun notificationOverflowIsBoundedAndDoesNotBlockControlProbe() = runBlocking {
    fixture(true) { fixture ->
      val peer = fixture.client
      repeat(6) { assertTrue(peer.notify(BinaryFrame(66, byteArrayOf(4)))) }
      assertTrue(peer.probe(1000))
      repeat(40) { peer.notify(BinaryFrame(66, byteArrayOf(5))) }
      withTimeout(2000) {
        while (fixture.server.hasLink("quic")) delay(2)
      }
      fixture.waitForEmpty()
      assertTrue(peer.hasLink(PeerConnection.LABEL_LAN))
    }
  }

  private class ChunkStream(
    chunks: List<ByteArray>,
    private val output: MutableList<ByteArray> = mutableListOf(),
  ) : TransportStream {
    private val input = ArrayDeque(chunks)
    override val streamId: Long = 0
    override val maxChunkBytes = QUIC_CHUNK
    override suspend fun write(bytes: ByteArray) {
      output.add(bytes.copyOf())
    }

    override suspend fun read(): ByteArray? = input.removeFirstOrNull()
    override suspend fun closeWrite() = Unit
    override fun reset(code: Long) = Unit
    override fun close() = Unit
  }

  @Test
  fun varintBoundariesAndQuotaRelease() = runBlocking {
    val vectors = listOf(
      63L to "3f", 64L to "4040", 16383L to "7fff", 16384L to "80004000",
      (1L shl 30) to "c000000040000000", MAX_QUIC_NUMBER to "ffffffffffffffff",
    )
    vectors.forEach { (value, hex) -> assertEquals(hex, quicNumber(value).hex()) }
    val quota = QuicBudget(1, 64)
    quota.stream().use {
      assertEquals(21, assertFailsWith<ExchangeException> { quota.stream() }.code.wireCode)
      quota.buffer(false, 32).use {
        assertEquals(21, assertFailsWith<ExchangeException> { quota.buffer(false, 1) }.code.wireCode)
        quota.buffer(true, 32).use { assertEquals(1 to 64L, quota.usage()) }
      }
    }
    assertEquals(0 to 0L, quota.usage())
    val unknown = QuicFailure(QuicFailureDomain.APPLICATION, MAX_QUIC_NUMBER, "")
    assertEquals(TransportErrorCode.ERROR_STREAM_RESET, unknown.code)
    assertEquals(MAX_QUIC_NUMBER, unknown.rawCode)
    assertNotEquals(QuicFailure(QuicFailureDomain.TLS, 19, "").code, QuicFailure(QuicFailureDomain.OS, 19, "").code)
  }

  private suspend fun fixture(
    quic: Boolean,
    reverse: Boolean = false,
    fragmentBytes: Int = 4096,
    wire: WireCodec<BinaryFrame> = codec,
    budget: Long = 4L * 1024 * 1024,
    block: suspend CoroutineScope.(Fixture) -> Unit,
  ) = withTimeout(20_000) {
    val fixture = Fixture(this, fragmentBytes, wire, budget)
    try {
      if (quic) fixture.start(reverse).forEach { it.getOrThrow() }
      block(fixture)
    } finally {
      fixture.client.close()
      fixture.server.close()
    }
  }

  private inner class Fixture(
    private val scope: CoroutineScope,
    private val fragmentBytes: Int,
    private val wire: WireCodec<BinaryFrame>,
    private val budget: Long,
  ) {
    val serves = AtomicInteger()
    val events = kotlinx.coroutines.channels.Channel<Int>(4)
    var notification: suspend (BinaryFrame) -> Unit = { events.send(it.payload.single().toInt()) }
    var rpc: (suspend (Exchange<BinaryFrame>, BinaryFrame) -> Unit)? = null
    var recordSend: suspend () -> Unit = {}
    val activeRpc = CompletableDeferred<Unit>()
    val finishRpc = CompletableDeferred<Unit>()
    val handledPipes = AtomicInteger()
    val slowEntered = CompletableDeferred<Unit>()
    val releaseSlow = CompletableDeferred<Unit>()
    val client = connection(scope, true)
    val server = connection(scope, false)
    var a: FakeMultiplexedLink? = null
    var b: FakeMultiplexedLink? = null

    init {
      val records = com.betterhv.transport.core.bench.FakeLink.duplex(4096)
      val clientLink = object : RecordLink by lan(records.first) {
        override suspend fun send(record: ByteArray) {
          recordSend()
          records.first.send(record)
        }
      }
      client.attach(clientLink, client.session.handshakeLinkCipher(4096))
      server.attach(lan(records.second), server.session.handshakeLinkCipher(4096))
    }

    private fun lan(link: RecordLink): RecordLink = object : RecordLink by link {
      override val label = PeerConnection.LABEL_LAN
    }

    private fun connection(scope: CoroutineScope, initiator: Boolean): PeerConnection<BinaryFrame> {
      val caps = NegotiatedCapabilities(3, 8, 65536, budget, FEATURE_DATA_PIPE or FEATURE_LINK_UPGRADE)
      val session = ProtocolSession("remote", 19, keys(), caps, initiator)
      return PeerConnection(
        session, scope, wire, ExchangeResponder { exchange, first ->
          serves.incrementAndGet()
          rpc?.let {
            it(exchange, first)
            return@ExchangeResponder
          }
          if (first.tag == 67) {
            activeRpc.complete(Unit)
            finishRpc.await()
          }
          if (first.tag == 65) exchange.fail(TransportErrorCode.ERROR_UNREACHABLE, "unavailable")
          else {
            exchange.send(first)
            if (first.payload.contentEquals(byteArrayOf(9))) {
              try {
                exchange.send(exchange.receive(40))
              } catch (_: ExchangeException) {
                // A second frame is optional.
              }
            }
          }
        },
        onNotification = { notification(it) },
        resolvePipeHandler = { name ->
          when (name) {
            "slow" -> { _ ->
              slowEntered.complete(Unit)
              releaseSlow.await()
            }
            "文件", "x".repeat(128) -> { pipe ->
              handledPipes.incrementAndGet()
              pipe.write(pipe.readAll())
            }
            else -> null
          }
        },
      )
    }

    suspend fun start(
      reverse: Boolean,
      fault: String? = null,
      heldCommit: CompletableDeferred<suspend () -> Unit>? = null,
      label: String = "quic",
      ticket: ByteArray = id,
      replace: Boolean = false,
      hook: (FakeMultiplexedLink, FakeMultiplexedLink) -> Unit = { _, _ -> },
    ): List<Result<Unit>> = coroutineScope {
      val left = makeLink(client, !reverse, fault, label)
      val right = makeLink(server, reverse, fault, label)
      val oldLeft = if (replace) client.pickLink(PeerConnection.LABEL_LAN) else null
      val oldRight = if (replace) server.pickLink(PeerConnection.LABEL_LAN) else null
      hook(left, right)
      right.holdCommitted = heldCommit
      left.peer = right
      right.peer = left
      a = left
      b = right
      listOf(
        async {
          runCatching {
            client.attachQuic(left, grant(client, left, null, ticket), oldLeft, random = { ByteArray(it) { 11 } })
          }
        },
        async {
          runCatching {
            server.attachQuic(right, grant(server, right, fault, ticket), oldRight, random = { ByteArray(it) { 22 } })
          }
        },
      ).awaitAll()
    }

    suspend fun startEngine() = coroutineScope {
      val ports = PairedQuicPort(pinC, pinS)
      val path = QuicInterfaceLease(
        QuicInterfaceLease.Platform.ANDROID_NETWORK, 1, 1, 0, InetAddress.getByName("127.0.0.1"),
      )
      val callee = QuicNativeAttempt(QuicEngineProvider { ports.server }, scope, path, false)
      val caller = QuicNativeAttempt(QuicEngineProvider { ports.client }, scope, path, true)
      try {
        callee.identity()
        caller.identity()
        val endpoint = callee.reserveListener(DEFAULT_QUIC_ALPN)
        callee.configure(QuicPeerTrust(byteArrayOf(0x30, 0), pinC, DEFAULT_QUIC_ALPN), 8, budget)
        caller.configure(QuicPeerTrust(byteArrayOf(0x30, 0), pinS, DEFAULT_QUIC_ALPN), 8, budget)
        val left = caller.connect(newRoute(client, "quic"), endpoint)
        val right = callee.connect(newRoute(server, "quic"))
        val remote = async(start = CoroutineStart.UNDISPATCHED) {
          server.attachQuic(right, grant(server, right, null, id), random = { ByteArray(it) { 22 } })
        }
        client.attachQuic(left, grant(client, left, null, id), random = { ByteArray(it) { 11 } })
        remote.await()
        ports
      } catch (error: Throwable) {
        callee.close()
        caller.close()
        throw error
      }
    }

    private fun newRoute(peer: PeerConnection<BinaryFrame>, label: String): LinkRoute {
      val generation = peer.nextUpgradeGeneration()
      assertTrue(peer.armUpgrade())
      return peer.nextQuicRoute(generation, label, LinkMedium.LAN, null)
    }

    private fun makeLink(
      peer: PeerConnection<BinaryFrame>,
      physicalClient: Boolean,
      fault: String?,
      label: String,
    ): FakeMultiplexedLink {
      val route = newRoute(peer, label)
      val pin = if (peer.session.initiator) pinS else pinC
      val alpn = if (fault == "alpn") "wrong-alpn" else DEFAULT_QUIC_ALPN
      val tls = QuicTlsResult(
        alpn, if (fault == "pin") ByteArray(32) else pin, fault != "no-client-cert", false, false,
      )
      return FakeMultiplexedLink(route, physicalClient, tls, fragmentBytes)
    }

    fun addFallback() {
      val pair = com.betterhv.transport.core.bench.FakeLink.duplex(4096)
      client.attach(pair.first, client.session.linkCipher("backup", byteArrayOf(9), 4096))
      server.attach(pair.second, server.session.linkCipher("backup", byteArrayOf(9), 4096))
    }

    suspend fun waitForEmpty() = withTimeout(2000) {
      while (client.quicUsage() != (0 to 0L) || server.quicUsage() != (0 to 0L)) delay(2)
    }
  }

  private fun grant(
    peer: PeerConnection<BinaryFrame>,
    link: MultiplexedLink,
    fault: String?,
    ticket: ByteArray,
  ): QuicAuthorization {
    val listenerIsInitiator = if (link.client) !peer.session.initiator else peer.session.initiator
    val flights = fakeQuicFlights(
      listenerIsInitiator, ticket, pinC, pinS, "test-service", "binary", if (fault == "transcript") 3 else 4,
    )
    val transcript = QuicAttachTranscript.freeze(peer.session, DEFAULT_QUIC_ALPN, flights)
    return QuicAuthorization(transcript, link.route.generation, peer.session.initiator, link.client) { 5000L }
  }

  private fun keys(): SessionKeys = SessionKeys.derive(
    ByteArray(32) { 5 }, 123, ByteArray(16) { 6 }, ByteArray(16) { 7 }, SessionKeys.sessionIdBytes(19),
  )

  private suspend fun DataPipe.readAll(): ByteArray {
    val result = ByteArrayOutputStream()
    while (true) result.write(read() ?: return result.toByteArray())
  }

  private fun String.hexBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

  private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
}
