package io.peerconnection.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClassicSdpQueueTest {
  @Test
  fun aMatchGivesTheCallerTimeToConnectBeforeAnyOtherQuery() {
    val requests = ClassicSdpQueue<Int>(4)
    val started = mutableListOf<Int>()
    requests.offer("pc", 1, false)
    requests.offer("other", 2, false)
    requests.dispatch(0, started::add)
    requests.dispatch(100, started::add)
    assertFalse(requests.complete("unrelated", true, 200))
    assertTrue(requests.complete("pc", true, 300))
    requests.dispatch(301, started::add)
    requests.dispatch(1_799, started::add)
    assertEquals(listOf(1), started)
    requests.clear()
    requests.dispatch(1_800, started::add)
    assertEquals(listOf(1), started)
    assertTrue(requests.idle)
  }

  @Test
  fun nearbyDeviceMovesAheadOfOfflineBondsAndLateRepliesAreIgnored() {
    val requests = ClassicSdpQueue<Int>(3)
    val started = mutableListOf<Int>()
    requests.offer("A", 1, false)
    requests.offer("B", 2, false)
    requests.offer("C", 3, false)
    requests.offer("D", 4, false)
    requests.dispatch(0, started::add)
    requests.offer("C", 3, true)
    requests.dispatch(12_000, started::add)
    assertFalse(requests.complete("A", true, 12_020))
    assertTrue(requests.complete("C", false, 12_050))
    requests.dispatch(12_060, started::add)
    assertEquals(listOf(1, 3, 2), started)
    assertTrue(requests.complete("B", true, 12_300))
    assertTrue(requests.idle)
  }

  @Test
  fun aRejectedStartDoesNotBlockTheNextQueryOrSuppressFutureSightings() {
    val requests = ClassicSdpQueue<Int>(2)
    val started = mutableListOf<Int>()
    requests.offer("offline", 1, false)
    requests.offer("available", 2, false)
    requests.dispatch(0) { started.add(it) && it == 2 }
    assertTrue(requests.complete("available", true, 100))
    requests.offer("offline", 1, true)
    requests.dispatch(1_599, started::add)
    assertEquals(listOf(1, 2), started)
    requests.dispatch(1_600, started::add)
    assertEquals(listOf(1, 2, 1), started)
  }
}
