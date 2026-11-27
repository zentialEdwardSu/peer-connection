package com.betterhv.transport.core.bench

import com.betterhv.transport.core.session.ChannelRecordLink
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.session.RecordLink
import kotlinx.coroutines.delay
import java.util.Random

/**
 * Deterministic in-memory link for benchmarks and fault tests. A record is delivered after
 * [rttMillis] and dropped with [lossRate]; [mtu] is asserted rather than enforced so a benchmark
 * fails visibly when fragmentation regresses.
 */
class FakeLink(
  private val rttMillis: Long = 20,
  private val lossRate: Double = 0.0,
  private val mtu: Int = 247,
  seed: Long = 1,
) {
  private val random = Random(seed)
  var roundTrips: Int = 0
    private set
  var droppedRecords: Int = 0
    private set

  init {
    require(lossRate in 0.0..1.0)
    require(mtu >= 64)
  }

  fun exchange(records: List<ByteArray>): List<ByteArray> {
    roundTrips++
    if (rttMillis > 0) Thread.sleep(rttMillis)
    return records.filter { record ->
      require(record.size <= mtu) { "Record ${record.size} exceeds fake MTU $mtu" }
      val keep = random.nextDouble() >= lossRate
      if (!keep) droppedRecords++
      keep
    }
  }

  fun reset() {
    roundTrips = 0
    droppedRecords = 0
  }

  companion object {
    /** An ordered full-duplex record link with configurable delay and MTU. */
    fun duplex(mtu: Int = 247, latencyMillis: Long = 0): Pair<RecordLink, RecordLink> {
      require(mtu >= 64 && latencyMillis >= 0)
      lateinit var left: ChannelRecordLink
      lateinit var right: ChannelRecordLink
      suspend fun transmit(record: ByteArray, target: ChannelRecordLink) {
        require(record.size <= mtu)
        if (latencyMillis > 0) delay(latencyMillis)
        check(target.deliver(record)) { "Fake link closed" }
      }
      left = ChannelRecordLink(PeerConnection.LABEL_BLE, mtu, { transmit(it, right) }, { right.close() })
      right = ChannelRecordLink(PeerConnection.LABEL_BLE, mtu, { transmit(it, left) }, { left.close() })
      return left to right
    }
  }

}
