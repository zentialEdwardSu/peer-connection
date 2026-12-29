package io.peerconnection.android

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
import java.util.UUID

class BleDriverTest {
  @Test
  fun dynamicUuidKeepsTheExactServiceAndRejectsMalformedHints() {
    val hint = byteArrayOf(0xd1.toByte(), 0x1f, 0x81.toByte(), 0x73, 0x4a, 0xb2.toByte(), 0x10, 0x7c, 0x55, 0xe9.toByte())
    val service = UUID.fromString("d36f7a91-9452-d11f-8173-4ab2107c55e9")
    assertEquals(service, DynamicBleHint.uuid(hint))
    assertArrayEquals(hint, DynamicBleHint.fromUuid(service))
    val current = hint.copyOf().also { it[0] = 0xd2.toByte() }
    val currentService = UUID.fromString("d36f7a91-9452-d21f-8173-4ab2107c55e9")
    assertEquals(currentService, DynamicBleHint.uuid(current))
    assertArrayEquals(current, DynamicBleHint.fromUuid(currentService))
    val joinable = current.copyOf().also { it[1] = 0x3e }
    assertArrayEquals(joinable, DynamicBleHint.fromUuid(DynamicBleHint.uuid(joinable)))
    val planned = current.copyOf().also { it[0] = 0xd3.toByte(); it[1] = 0xfe.toByte() }
    assertArrayEquals(planned, DynamicBleHint.fromUuid(DynamicBleHint.uuid(planned)))
    for (flags in listOf(0x1e, 0x3e, 0x5c)) {
      val classic = current.copyOf().also { it[0] = 0xd4.toByte(); it[1] = flags.toByte() }
      assertArrayEquals(classic, DynamicBleHint.fromUuid(DynamicBleHint.uuid(classic)))
    }
    for (invalid in listOf(
      "d36f7a91-9452-d44c-8173-4ab2107c55e9",
      "d36f7a91-9452-d45e-8173-4ab2107c55e9",
      "d36f7a91-9452-d47c-8173-4ab2107c55e9",
      "d36f7a91-9452-d43c-8173-4ab2107c55e9",
      "d36f7a91-9452-d49c-8173-4ab2107c55e9",
      "d36f7a91-9452-d450-8173-4ab2107c55e9",
      "d36f7a91-9452-d45c-0000-0000107c55e9",
      "d36f7a91-9452-d3fc-8173-4ab2107c55e9",
      "b6e4f100-77b7-4d35-9f52-3b4be45c3010",
      "d36f7a91-9452-d31f-8173-4ab2107c55e9",
      "d36f7a91-9452-d23c-8173-4ab2107c55e9",
      "d36f7a91-9452-d25f-8173-4ab2107c55e9",
      "d36f7a91-9452-d29f-8173-4ab2107c55e9",
      "d36f7a91-9452-d213-8173-4ab2107c55e9",
      "d36f7a91-9452-d21f-0000-0000107c55e9",
      "d36f7a91-9452-d19f-8173-4ab2107c55e9",
      "d36f7a91-9452-d113-8173-4ab2107c55e9",
      "d36f7a91-9452-d11f-0000-0000107c55e9",
    )) assertNull(DynamicBleHint.fromUuid(UUID.fromString(invalid)))
  }

  @Test
  fun dynamicCandidateRefreshesAndRejectsAnOlderExactService() {
    var now = 0L
    var id = 0L
    val cache = BleCandidateCache({ ++id }, { now })
    val service = UUID.fromString("d36f7a91-9452-d11f-8173-4ab2107c55e9")
    val replacement = UUID.fromString("d36f7a91-9452-d11f-8173-4ab311223344")
    fun hit(uuid: UUID, rssi: Int = -55): DiscoveredBlePeer {
      val hint = checkNotNull(DynamicBleHint.fromUuid(uuid))
      return DiscoveredBlePeer("address", hint, null, hint, rssi = rssi, connectable = true)
    }

    val first = checkNotNull(cache.update(hit(service), service))
    now = 1_999
    assertNull(cache.update(hit(service, -60), service))
    now = 2_000
    assertEquals(first.id, checkNotNull(cache.update(hit(service, -60), service)).id)
    assertEquals(service, cache.selection(first.id, service)?.service)
    assertNull(cache.connectable(first.id))

    val update = checkNotNull(cache.update(hit(replacement), replacement))
    assertEquals(first.id, update.id)
    assertNull(cache.selection(first.id, service))
    assertEquals(replacement, cache.selection(first.id, replacement)?.service)
    now = 17_000
    assertNull(cache.selection(first.id, replacement))
  }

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
