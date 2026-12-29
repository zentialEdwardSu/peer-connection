package io.peerconnection.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.UUID

class AndroidSessionPathsTest {
  @Test
  fun classicAddressMatchesOnlyExactSdpEvidence() {
    val address = "11:22:33:44:55:AB"
    fun device(sdpAddress: ByteArray?) = AndroidNearbyDevice(
      Any(), AndroidNearbyId(1, 2), null, null,
      incoming = false, hasLan = false, hasBle = false,
      classicAddressBytes = sdpAddress,
    )
    assertTrue(device(classicAddress(address)).matchesClassicAddress("11:22:33:44:55:ab"))
    assertFalse(device(classicAddress(address)).matchesClassicAddress("11:22:33:44:55:AC"))
    assertFalse(device(null).matchesClassicAddress(address))
  }

  @Test
  fun keepsSystemEncodingAndReservesApplicationPairingService() {
    val system = AndroidNearbyBluetooth(AndroidBluetoothPairingMode.SYSTEM.defaultService)
    val application = AndroidNearbyBluetooth(AndroidBluetoothPairingMode.APPLICATION)
    assertEquals(AndroidBluetoothPairingMode.SYSTEM, system.pairingMode)
    assertEquals(0, system.encode()[0].toInt())
    assertEquals(4, application.encode()[0].toInt())
    assertEquals(UUID.fromString("c3a52106-0991-40d1-9e4c-0c049e7c7d35"), application.service)
    assertEquals(system.encode().size, application.encode().size)
    assertThrows(IllegalArgumentException::class.java) {
      AndroidNearbyBluetooth(application.service)
    }
  }

  @Test
  fun acceptsMatchingCustomSystemServiceAndRejectsInvalidEndpoints() {
    val custom = UUID.fromString("194dfb29-3674-4556-a5f8-fe276b76860c")
    val address = "11:22:33:44:55:AB"
    val fallback = AndroidBluetoothPairingMode.SYSTEM.defaultService
    val config = AndroidNearbyBluetooth(custom, remote = AndroidRfcommEndpoint(address, custom))
    assertEquals(custom, config.service)
    assertEquals(2, config.encode()[0].toInt())
    assertThrows(IllegalArgumentException::class.java) { AndroidNearbyBluetooth(UUID(0, 0)) }
    assertThrows(IllegalArgumentException::class.java) { AndroidRfcommEndpoint(address, UUID(0, 0)) }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidNearbyBluetooth(custom, remote = AndroidRfcommEndpoint(address, fallback))
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidNearbyBluetooth(AndroidBluetoothPairingMode.APPLICATION, remote = AndroidRfcommEndpoint(address, custom))
    }
  }

  @Test
  fun encodesMediaAndProtocolsSeparately() {
    val lan = AndroidLinkSelection(AndroidLinkMedium.LAN)
    val quic = lan.copy(protocol = AndroidLinkProtocol.QUIC)
    val classic = AndroidLinkSelection(AndroidLinkMedium.CLASSIC_BLUETOOTH, AndroidLinkProtocol.RFCOMM)
    assertArrayEquals(intArrayOf(4, 6, 23), AndroidSessionOptions(fallbacks = listOf(lan, quic, classic)).encodeFallbacks())
    assertEquals(classic, AndroidLinkSelection.decode(23))
    assertThrows(IllegalArgumentException::class.java) { lan.copy(protocol = AndroidLinkProtocol.RFCOMM) }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidSessionOptions(bluetoothOnly = true, fallbacks = listOf(lan)).encodeFallbacks()
    }
  }

  @Test
  fun keepsDefaultBudgetDistinctFromAnEqualExplicitDeadline() {
    assertEquals(-1L, DEFAULT_BUSINESS_TIMEOUT)
    assertEquals(30_000L, explicitBusinessTimeout(30_000))
    assertThrows(IllegalArgumentException::class.java) { explicitBusinessTimeout(DEFAULT_BUSINESS_TIMEOUT) }
    assertEquals(300_000L, AndroidSessionTiming(recoveryTimeoutMillis = 300_000).recoveryTimeoutMillis)
    assertThrows(IllegalArgumentException::class.java) {
      AndroidSessionTiming(heartbeatIntervalMillis = 0)
    }
  }
}
