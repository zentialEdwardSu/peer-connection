package com.betterhv.peer.android

import android.bluetooth.BluetoothGatt
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BleDriverTest {
  @Test
  fun candidateCacheExpiresEvictsAndRejectsNonconnectableEntries() {
    var now = 0L
    var id = 0L
    val cache = BleCandidateCache({ ++id }, { now }, ttlMillis = 100, capacity = 2)
    fun observation(address: String, connectable: Boolean? = true) =
      DiscoveredBlePeer(address, byteArrayOf(), null, rssi = -52, connectable = connectable)

    val first = checkNotNull(cache.update(observation("a")))
    now = 25
    assertNull(cache.update(observation("a").copy(rssi = -55)))
    assertEquals(-55, cache.connectable(first.id)?.rssi)
    val blocked = checkNotNull(cache.update(observation("b", false)))
    assertNull(cache.connectable(blocked.id))
    now = 50
    val third = checkNotNull(cache.update(observation("c")))
    assertNull(cache.connectable(first.id))
    assertNotNull(cache.connectable(third.id))
    now = 150
    assertNull(cache.connectable(third.id))
    assertNotEquals(third.id, checkNotNull(cache.update(observation("c"))).id)
  }

  @Test
  fun attMtuAndRetryClassification() {
    assertEquals(20, attValueLimit(23))
    assertEquals(244, attValueLimit(247))
    assertEquals(512, attValueLimit(517))
    assertTrue(retryableGattStatus(133))
    assertTrue(retryableGattStatus(62))
    for (status in listOf(5, 8, 15, 0)) assertFalse(retryableGattStatus(status))
  }

  @Test
  fun gattWriteValidationPrecedesSuccess() {
    assertEquals(BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, gattWriteStatus(false, false, 0, true, true))
    assertEquals(BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, gattWriteStatus(true, true, 0, true, true))
    assertEquals(BluetoothGatt.GATT_INVALID_OFFSET, gattWriteStatus(true, false, 1, true, true))
    assertEquals(BluetoothGatt.GATT_WRITE_NOT_PERMITTED, gattWriteStatus(true, false, 0, false, true))
    assertEquals(BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH, gattWriteStatus(true, false, 0, true, false))
    assertEquals(BluetoothGatt.GATT_SUCCESS, gattWriteStatus(true, false, 0, true, true))
  }

  @Test
  fun inboxAcceptsAnMtu23BurstAndFailsExplicitlyAtTheByteBudget() = runBlocking {
    val small = BleValueInbox()
    repeat(16) { assertTrue(small.offer(ByteArray(20) { it.toByte() })) }
    repeat(16) { assertArrayEquals(ByteArray(20) { it.toByte() }, small.receive()) }
    small.close()
    assertNull(small.receive())

    val full = BleValueInbox()
    repeat(3) { assertTrue(full.offer(ByteArray(512))) }
    assertFalse(full.offer(byteArrayOf(1)))
    repeat(3) { assertEquals(512, full.receive()?.size) }
    val failure = runCatching { full.receive() }.exceptionOrNull()
    assertTrue(failure is BleOverflowException)
  }
}
