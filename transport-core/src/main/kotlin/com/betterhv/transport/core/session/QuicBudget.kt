
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.selects.select

/** One accountant for candidate, ready and draining QUIC links in this session. */
internal class QuicBudget(val maxStreams: Int, maxBytes: Long) {
  private val outgoingLimit = maxBytes / 2
  private val incomingLimit = maxBytes - outgoingLimit
  private var streams = 0
  private var releasedBytes = CompletableDeferred<Unit>()
  private var outgoing = 0L
  private var incoming = 0L
  private var controlIncoming = 0L
  private var controlOutgoing = 0L
  private var controlHeader = 0
  private val flowUsage = mutableMapOf<Pair<Any, Boolean>, Long>()
  private val pendingReceive = mutableMapOf<Any, Long>()
  private val peaks = mutableMapOf<String, Long>()

  fun flowLimit(outbound: Boolean): Int {
    val limit = if (outbound) outgoingLimit else incomingLimit
    return minOf(Int.MAX_VALUE.toLong(), limit / 2, maxOf(QUIC_FRAME_LIMIT.toLong(), limit / 4)).toInt()
  }

  fun chunkLimit(outbound: Boolean): Int = (flowLimit(outbound) / 8).coerceIn(1, QUIC_CHUNK)

  fun flow(route: LinkRoute, streamId: Long): Any = route.instanceId to streamId

  @Synchronized
  fun peaks(): Map<String, Long> = peaks.toMap()

  private fun recordPeak(layer: String, current: Long) {
    peaks[layer] = maxOf(peaks[layer] ?: 0L, current)
  }

  @Synchronized
  fun stream(): AutoCloseable {
    if (streams >= maxStreams) exhausted()
    streams++
    return Reservation { synchronized(this) { streams-- } }
  }

  @Synchronized
  fun buffer(
    outbound: Boolean,
    size: Int,
    flow: Any? = null,
    layer: String = "core",
  ): AutoCloseable = reserveBuffer(outbound, size, flow, layer)

  private fun reserveBuffer(
    outbound: Boolean, size: Int, flow: Any?, layer: String,
  ): BufferReservation {
    require(size >= 0)
    val limit = if (outbound) outgoingLimit else incomingLimit
    val used = if (outbound) outgoing else incoming
    val key = flow?.let { it to outbound }
    val inUse = flowUsage[key] ?: 0L
    if (size == 0) return BufferReservation(0) {}
    if (size > limit - used || key != null && size > flowLimit(outbound) - inUse) exhausted()
    if (layer == "port-rx" && flow != null) {
      val held = pendingReceive[flow] ?: 0L
      val allPending = layerUsage[layer to false] ?: 0L
      if (size > flowLimit(false) / 2 - held || size > incomingLimit / 2 - allPending) exhausted()
      pendingReceive[flow] = held + size
    }
    if (outbound) outgoing += size else incoming += size
    if (key != null) {
      flowUsage[key] = inUse + size
      recordPeak("stream", inUse + size)
    }
    val direction = if (outbound) "send" else "receive"
    val layerKey = layer to outbound
    val layerBytes = (layerUsage[layerKey] ?: 0L) + size
    layerUsage[layerKey] = layerBytes
    recordPeak("$layer-$direction", layerBytes)
    recordPeak(direction, used + size)
    recordPeak("session", outgoing + incoming)
    return BufferReservation(size) { released ->
      if (outbound) outgoing -= released else incoming -= released
      releaseUsage(layerUsage, layerKey, released)
      if (key != null) releaseUsage(flowUsage, key, released)
      if (layer == "port-rx" && flow != null) releaseUsage(pendingReceive, flow, released)
      val wake = releasedBytes
      releasedBytes = CompletableDeferred()
      wake.complete(Unit)
    }
  }

  suspend fun awaitBuffer(
    outbound: Boolean,
    size: Int,
    flow: Any,
    layer: String,
    failure: Deferred<ExchangeException>? = null,
  ): AutoCloseable = awaitReservation(outbound, size, flow, layer, failure)

  suspend fun awaitReservation(
    outbound: Boolean,
    size: Int,
    flow: Any,
    layer: String,
    failure: Deferred<ExchangeException>? = null,
  ): BufferReservation {
    if (size > flowLimit(outbound)) exhausted()
    while (true) {
      val wake = synchronized(this) {
        if (failure?.isCompleted == true) return@synchronized releasedBytes
        try {
          return reserveBuffer(outbound, size, flow, layer)
        } catch (_: ExchangeException) {
          releasedBytes
        }
      }
      if (failure == null) wake.await()
      else select<Unit> {
        failure.onAwait { throw it }
        wake.onAwait {}
      }
    }
  }

  private val layerUsage = mutableMapOf<Pair<String, Boolean>, Long>()

  private fun <K> releaseUsage(values: MutableMap<K, Long>, key: K, size: Int) {
    val remaining = values.getValue(key) - size
    if (remaining == 0L) values.remove(key) else values[key] = remaining
  }

  @Synchronized
  fun layerBytes(): Map<String, Long> = buildMap {
    for ((key, bytes) in layerUsage) {
      val (layer, outbound) = key
      put("$layer-${if (outbound) "send" else "receive"}", bytes)
    }
    put("control-header", controlHeader.toLong())
    put("control-body-receive", controlIncoming)
  }

  @Synchronized
  fun controlHeader(size: Int): AutoCloseable {
    if (size > CONTROL_HEADER_LIMIT - controlHeader) exhausted()
    controlHeader += size
    recordPeak("control-header", controlHeader.toLong())
    return Reservation { synchronized(this) { controlHeader -= size } }
  }

  fun controlIngress(route: LinkRoute, expectType: Boolean) = QuicControlIngress(expectType) { header, control, app ->
    val credit = ArrayList<AutoCloseable>(3)
    try {
      if (header > 0) credit += controlHeader(header)
      if (control > 0) credit += controlBuffer(false, control)
      if (app > 0) credit += buffer(false, app, flow(route, 0), "port-rx")
      AutoCloseable { credit.forEach(AutoCloseable::close) }
    } catch (error: Throwable) {
      credit.forEach(AutoCloseable::close)
      throw error
    }
  }

  @Synchronized
  fun controlBuffer(outbound: Boolean, size: Int): AutoCloseable {
    val used = if (outbound) controlOutgoing else controlIncoming
    val limit = QUIC_FRAME_LIMIT + 16 - if (outbound) 0 else CONTROL_HEADER_LIMIT
    if (size > limit - used) exhausted()
    if (outbound) controlOutgoing += size else controlIncoming += size
    return Reservation {
      synchronized(this) {
        if (outbound) controlOutgoing -= size else controlIncoming -= size
      }
    }
  }

  fun frameLimit(outbound: Boolean): Int {
    // Leave room for the other endpoint's pending credit, both bridge copies and the frame prefix.
    return (flowLimit(outbound) / 2 - 2 * chunkLimit(outbound) - 8).coerceIn(0, QUIC_FRAME_LIMIT)
  }

  @Synchronized
  fun usage(): Pair<Int, Long> = streams to (outgoing + incoming)

  @Synchronized
  fun controlUsage(): Long = controlIncoming + controlOutgoing + controlHeader

  internal inner class BufferReservation(
    private var size: Int,
    private val release: (Int) -> Unit,
  ) : AutoCloseable {
    fun shrinkTo(retained: Int) = synchronized(this@QuicBudget) {
      require(retained in 0..size)
      val freed = size - retained
      size = retained
      if (freed != 0) release(freed)
    }

    override fun close() = shrinkTo(0)
  }

  private class Reservation(private val release: () -> Unit) : AutoCloseable {
    private val closed = AtomicBoolean()
    override fun close() {
      if (closed.compareAndSet(false, true)) release()
    }
  }

  private companion object {
    const val CONTROL_HEADER_LIMIT = 1024
  }

  private fun exhausted(): Nothing =
    quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "QUIC session quota exhausted")
}
