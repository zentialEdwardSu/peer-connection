package io.peerconnection.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class BleReceiverScannerTest {
  @Test
  fun restartsUseRemainingBudgetAndWaitersDoNotConsumeIt() {
    val budget = BleScanBudget()
    repeat(5) { assertEquals(0L, budget.reserve(it * 500L)) }
    assertEquals(28_000L, budget.reserve(2_500))
    assertEquals(1L, budget.reserve(30_499))
    assertEquals(0L, budget.reserve(30_500))
    assertEquals(500L, budget.reserve(30_500))
    assertEquals(0L, budget.reserve(31_000))
  }

  @Test
  fun frameworkThrottleSurvivesControllerRecreation() {
    val budget = BleScanBudget()
    budget.failed(3, 0)
    assertEquals(0L, budget.reserve(0))
    budget.failed(6, 50)
    assertEquals(30_499L, budget.reserve(51))
    assertEquals(0L, budget.reserve(30_550))
  }

  @Test
  fun serviceOnlyReportDoesNotEraseEarlierScanResponse() {
    val previous = DiscoveredBlePeer("id", byteArrayOf(1, 2), "peer")
    val update = DiscoveredBlePeer("id", byteArrayOf(), null)
    assertEquals(previous, mergeDiscoveredBlePeer(previous, update))
  }

  @Test
  fun updatedAdvertisementReplacesEarlierBytes() {
    val previous = DiscoveredBlePeer("id", byteArrayOf(1, 2), "peer")
    val update = DiscoveredBlePeer("id", byteArrayOf(3, 4), null)
    val merged = mergeDiscoveredBlePeer(previous, update)
    assertEquals("peer", merged.deviceName)
    assertArrayEquals(update.rawAdvertisementData, merged.rawAdvertisementData)
  }
}
