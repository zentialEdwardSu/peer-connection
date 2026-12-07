
package com.betterhv.transport.core.session

import com.betterhv.transport.core.spi.DEFAULT_QUIC_ALPN
import com.betterhv.transport.core.spi.QuicFailure
import com.betterhv.transport.core.spi.QuicFailureDomain
import com.betterhv.transport.core.spi.QuicTlsResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.selects.select
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

internal class FakeMultiplexedLink(
  override val route: LinkRoute,
  override val client: Boolean,
  override val tls: QuicTlsResult,
  private val fragmentBytes: Int = 127,
) : MultiplexedLink {
  override val state = MutableStateFlow(LinkState.Attaching)
  private val accepted = Channel<TransportStream>(32)
  private val accounting = CompletableDeferred<QuicBudget>()
  private val next = AtomicLong(if (client) 0 else 1)
  private val streams = ConcurrentHashMap<Long, PairOfStreams>()
  lateinit var peer: FakeMultiplexedLink
  var openGate: CompletableDeferred<Unit>? = null
  var writeHook: suspend (Long, ByteArray) -> Unit = { _, _ -> }
  var admissionHook: suspend () -> Unit = {}
  var finHook: suspend (Long) -> Unit = {}
  var controlSide: TransportStream? = null
    private set
  val openEntered = CompletableDeferred<Unit>()
  private var activeBudget: QuicBudget? = null
  private lateinit var ingress: QuicControlIngress
  var holdCommitted: CompletableDeferred<suspend () -> Unit>? = null
  val businessRead = CompletableDeferred<Unit>()
  val opened: Long get() = next.get() / 4

  override fun configureBudget(budget: QuicBudget) {
    activeBudget = budget
    ingress = budget.controlIngress(route, expectType = !client)
    accounting.complete(budget)
  }

  override fun ready() {
    state.compareAndSet(LinkState.Attaching, LinkState.Ready)
  }

  override suspend fun openStream(): TransportStream {
    val remote = openGate
    if (remote != null) {
      openEntered.complete(Unit)
      remote.await()
    }
    return inject(next.getAndAdd(4))
  }

  suspend fun inject(id: Long): TransportStream {
    check(state.value != LinkState.Closed)
    val pair = PairOfStreams().also { streams[id] = it }
    val outgoing = pair.Side(id, pair.a, pair.b, this)
    val incoming = pair.Side(id, pair.b, pair.a, peer)
    if (id == 0L) {
      controlSide = outgoing
      peer.controlSide = incoming
    }
    peer.accepted.send(incoming)
    return outgoing
  }

  override suspend fun acceptStream(): TransportStream? {
    val result = accepted.receiveCatching()
    result.exceptionOrNull()?.let { throw it }
    return result.getOrNull()
  }

  override fun close(code: Long) {
    shut(code)
    peer.shut(code)
  }

  private fun shut(code: Long) {
    if (state.value == LinkState.Closed) return
    state.value = LinkState.Closed
    val failure = if (code == 0L) null else QuicFailure(QuicFailureDomain.APPLICATION, code, "Connection closed")
    accepted.close(failure)
    streams.values.forEach { it.reset(if (code == 0L) 7 else code) }
    streams.clear()
  }

  private class Pending(val bytes: ByteArray, val slot: AutoCloseable) : AutoCloseable {
    override fun close() = slot.close()
  }

  private inner class PairOfStreams {
    val a = Channel<Pending>(2, onUndeliveredElement = Pending::close)
    val b = Channel<Pending>(2, onUndeliveredElement = Pending::close)
    private val reset = AtomicReference<QuicFailure?>()
    private val failed = CompletableDeferred<QuicFailure>()
    private val closedSides = AtomicLong()

    fun reset(code: Long) {
      val failure = QuicFailure(QuicFailureDomain.APPLICATION, code, "Stream reset")
      if (reset.compareAndSet(null, failure)) {
        failed.complete(failure)
        a.cancel()
        b.cancel()
      }
    }

    inner class Side(
      override val streamId: Long,
      private val outgoing: Channel<Pending>,
      private val incoming: Channel<Pending>,
      private val writer: FakeMultiplexedLink,
    ) : TransportStream {
      override val maxChunkBytes: Int get() =
        if (streamId == 0L) QUIC_CHUNK else writer.activeBudget?.chunkLimit(true) ?: QUIC_CHUNK
      private val closed = java.util.concurrent.atomic.AtomicBoolean()
      private var input: Pending? = null
      private var offset = 0

      override suspend fun write(bytes: ByteArray) {
        reset.get()?.let { throw it }
        if (bytes.isEmpty()) return
        writer.writeHook(streamId, bytes)
        val holding = writer.holdCommitted
        if (holding != null && streamId == 0L && bytes.size == 34 && bytes[0] == 8.toByte()) {
          writer.holdCommitted = null
          holding.complete { write(bytes) }
          return
        }
        val budget = writer.peer.accounting.await()
        val flow = budget.flow(writer.peer.route, streamId)
        // The in-memory port owns a copy until read credit is transferred.
        val credit = if (streamId == 0L) writer.peer.ingress.claim(ByteBuffer.wrap(bytes)) else
          budget.awaitBuffer(false, bytes.size, flow, "port-rx")
        val pending = Pending(bytes.copyOf(), credit)
        try {
          select<Unit> {
            failed.onAwait { throw it }
            outgoing.onSend(pending) {}
          }
        } catch (error: Exception) {
          pending.close()
          throw reset.get() ?: error
        }
      }

      @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
      override suspend fun acceptPipe() {
        writer.admissionHook()
        // Checking the retained tail and queued arrivals defines the admission point.
        if (input != null || !incoming.isEmpty) quicMismatch("Payload before QUIC pipe admission")
        write(byteArrayOf(0))
      }

      override suspend fun read(): ByteArray? = readChunk()?.use { it.bytes }

      override suspend fun readChunk(): QuicChunk? = readBounded(QUIC_CHUNK, false)

      override suspend fun readControlChunk(capacity: Int, application: Boolean): QuicChunk? =
        readBounded(capacity, application)

      private suspend fun readBounded(capacity: Int, application: Boolean): QuicChunk? {
        reset.get()?.let { throw it }
        if (input == null) {
          val result = select {
            failed.onAwait { throw it }
            incoming.onReceiveCatching { it }
          }
          input = result.getOrNull()
          reset.get()?.let { throw it }
          result.exceptionOrNull()?.let { throw it }
          if (input == null) return null
          if (streamId != 0L) writer.businessRead.complete(Unit)
        }
        val size = minOf(fragmentBytes, maxChunkBytes, capacity)
        val budget = writer.accounting.await()
        val flow = budget.flow(writer.route, streamId)
        val charge = if (streamId == 0L && !application) budget.controlBuffer(false, size) else
          budget.buffer(false, size, flow, "bridge-rx")
        val output = ByteArray(size)
        var used = 0
        try {
          used = coalesce(output)
          if (used == size) return QuicChunk(output, charge)
          val copy = if (streamId == 0L && !application) budget.controlBuffer(false, used) else
            budget.buffer(false, used, flow, "bridge-rx")
          return QuicChunk(output.copyOf(used), copy)
        } finally {
          if (used != size) charge.close()
        }
      }

      private fun coalesce(output: ByteArray): Int {
        var used = 0
        while (true) {
          val chunk = checkNotNull(input)
          val count = minOf(output.size - used, chunk.bytes.size - offset)
          chunk.bytes.copyInto(output, used, offset, offset + count)
          offset += count
          used += count
          if (offset != chunk.bytes.size) return used
          chunk.close()
          input = null
          offset = 0
          if (used == output.size) return used
          input = incoming.tryReceive().getOrNull() ?: return used
        }
      }

      override suspend fun closeWrite() {
        writer.finHook(streamId)
        outgoing.close()
      }

      override fun reset(code: Long) = this@PairOfStreams.reset(code)

      override fun close() {
        if (!closed.compareAndSet(false, true)) return
        outgoing.close()
        input?.close()
        incoming.cancel()
        if (closedSides.incrementAndGet() == 2L) streams.remove(streamId, this@PairOfStreams)
      }
    }
  }
}

internal fun fakeQuicFlights(
  listenerIsInitiator: Boolean,
  id: ByteArray,
  pinC: ByteArray,
  pinS: ByteArray,
  service: String,
  codec: String,
  ackNonce: Byte = 4,
): List<ByteArray> {
  val caps = UpgradeCodecV1.encode(upgradeMessage(
    UpgradeOpcode.CAPS, ByteArray(16),
    UpgradeTag.SERVICE to service.encodeToByteArray(), UpgradeTag.CODEC to codec.encodeToByteArray(),
    UpgradeTag.MODES to byteArrayOf(1), UpgradeTag.CARRIERS to byteArrayOf(3), UpgradeTag.AUTH to byteArrayOf(3),
    UpgradeTag.GRACE to upgradeShort(1000), UpgradeTag.MAX_CONTROL to upgradeShort(4096),
  ))
  val proposal = UpgradeCodecV1.encode(upgradeMessage(
    UpgradeOpcode.PROPOSE, id, UpgradeTag.MODE to byteArrayOf(1), UpgradeTag.CARRIER to byteArrayOf(2),
    UpgradeTag.GRACE to upgradeShort(1000), UpgradeTag.LISTENER to byteArrayOf(if (listenerIsInitiator) 1 else 2),
  ))
  val accept = UpgradeCodecV1.encode(upgradeMessage(
    UpgradeOpcode.ACCEPT, id, UpgradeTag.DIGEST to flightHash(proposal),
  ))
  val ready = UpgradeCodecV1.encode(upgradeMessage(
    UpgradeOpcode.READY, id, UpgradeTag.ADDR to byteArrayOf(127, 0, 0, 1), UpgradeTag.PORT to upgradeShort(4321),
    UpgradeTag.NONCE to ByteArray(16), UpgradeTag.CA to byteArrayOf(0x30, 0),
    UpgradeTag.PIN to if (listenerIsInitiator) pinC else pinS,
    UpgradeTag.ALPN to DEFAULT_QUIC_ALPN.encodeToByteArray(),
  ))
  val ack = UpgradeCodecV1.encode(upgradeMessage(
    UpgradeOpcode.READY_ACK, id, UpgradeTag.PHASE to byteArrayOf(0), UpgradeTag.DIGEST to flightHash(ready),
    UpgradeTag.NONCE to ByteArray(16) { ackNonce },
    UpgradeTag.CA to byteArrayOf(0x30, 0), UpgradeTag.PIN to if (listenerIsInitiator) pinS else pinC,
    UpgradeTag.ALPN to DEFAULT_QUIC_ALPN.encodeToByteArray(),
  ))
  return listOf(caps, caps, proposal, accept, ready, ack)
}

private fun flightHash(bytes: ByteArray): ByteArray = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
