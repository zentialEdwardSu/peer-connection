package com.betterhv.transport.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class BleReceiverScannerTest {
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
