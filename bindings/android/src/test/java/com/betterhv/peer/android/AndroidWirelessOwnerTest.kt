package com.betterhv.peer.android

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class AndroidWirelessOwnerTest {
  @Test
  fun failedHostRetainsOwnershipDuringCleanupAndLateReleaseCannotDropAnotherLease() = runBlocking {
    val backend = Backend()
    val admission = AndroidWirelessAdmission(backend)
    val attempt = WirelessAttempt({ 1_000 }) { backend.authorizations++ }
    backend.failHost = true
    assertTrue(runCatching {
      admission.prepare(attempt, AndroidWifiRole.GROUP_OWNER, null, null, null)
    }.isFailure)
    val priorRelease = checkNotNull(backend.releaseHost)
    val blocked = runCatching { admission.station(attempt) }.exceptionOrNull() as AndroidWirelessException
    assertEquals(WirelessError.ERROR_BUSY, blocked.code)
    assertEquals(1, backend.authorizations)
    assertEquals(0, backend.stations)

    priorRelease()
    val station = admission.station(attempt)
    priorRelease()
    val blockedAgain = runCatching { admission.station(attempt) }.exceptionOrNull() as AndroidWirelessException
    assertEquals(WirelessError.ERROR_BUSY, blockedAgain.code)
    assertFalse(station.isLost)
    station.close()
    admission.station(attempt).close()
    assertEquals(2, backend.stations)
  }

  @Test
  fun deniedPermissionAndFailedStationLeaveNoOwner() = runBlocking {
    val backend = Backend()
    val admission = AndroidWirelessAdmission(backend)
    val attempt = WirelessAttempt({ 1_000 }) { backend.authorizations++ }
    backend.permission = false
    val denied = runCatching { admission.station(attempt) }.exceptionOrNull() as AndroidWirelessException
    assertEquals(WirelessError.ERROR_PENDING_APPROVAL, denied.code)
    assertEquals(0, backend.authorizations)

    backend.permission = true
    backend.failStation = true
    assertTrue(runCatching { admission.station(attempt) }.isFailure)
    backend.failStation = false
    admission.station(attempt).close()
    assertEquals(2, backend.authorizations)
    assertEquals(2, backend.stations)
  }

  private suspend fun AndroidWirelessAdmission.station(attempt: WirelessAttempt): WirelessBinding =
    prepare(attempt, AndroidWifiRole.STATION, byteArrayOf(192.toByte(), 168.toByte(), 49, 1),
      "DIRECT-test".encodeToByteArray(), "example-password".encodeToByteArray())

  private class Backend : AndroidWirelessBackend {
    var authorizations = 0
    var stations = 0
    var permission = true
    var failHost = false
    var failStation = false
    var releaseHost: (() -> Unit)? = null

    override fun hasPermission() = permission

    override suspend fun host(attempt: WirelessAttempt, release: () -> Unit): WirelessBinding {
      attempt.authorizeSideEffect()
      releaseHost = release
      check(!failHost) { "Asynchronous host cleanup is outstanding" }
      return lease(release)
    }

    override suspend fun station(
      attempt: WirelessAttempt, remote: InetAddress, ssid: ByteArray, passphrase: ByteArray, release: () -> Unit,
    ): WirelessBinding {
      attempt.authorizeSideEffect()
      stations++
      check(!failStation) { "Station setup failed" }
      return lease(release)
    }

    private fun lease(release: () -> Unit) = object : AndroidWirelessLease(::hasPermission) {
      override val localAddress: InetAddress = InetAddress.getByName("192.168.49.2")
      override val interfaceIndex = 1
      override val ssid = null
      override val passphrase = null
      override fun releaseResource() = release()
    }
  }
}
