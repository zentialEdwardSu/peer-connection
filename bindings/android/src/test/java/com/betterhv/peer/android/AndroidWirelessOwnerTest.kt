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

  @Test
  fun groupClientAndHostShareAdmissionAcrossPlatformsUntilRecoveryFinishes() = runBlocking {
    val first = Backend()
    val second = Backend()
    val ownership = AndroidWirelessOwnership()
    val original = AndroidWirelessAdmission(first, ownership)
    val newer = AndroidWirelessAdmission(second, ownership)
    val attempt = WirelessAttempt({ 1_000 }) {}
    val target = byteArrayOf(192.toByte(), 168.toByte(), 49, 1)
    val name = "DIRECT-test".encodeToByteArray()
    val pass = "example-password".encodeToByteArray()
    assertTrue(runCatching {
      original.prepare(attempt, AndroidWifiRole.GROUP_CLIENT, target, name, pass)
    }.isFailure)
    val recovered = checkNotNull(first.releaseClient)
    val busy = runCatching {
      newer.prepare(attempt, AndroidWifiRole.GROUP_OWNER, null, null, null)
    }.exceptionOrNull() as AndroidWirelessException
    assertEquals(WirelessError.ERROR_BUSY, busy.code)
    assertEquals(0, second.authorizations)
    recovered()
    newer.prepare(attempt, AndroidWifiRole.GROUP_OWNER, null, null, null).use {
      // A duplicated recovery callback from the old generation must not release the new one.
      recovered()
      val stillBusy = runCatching { original.station(attempt) }.exceptionOrNull() as AndroidWirelessException
      assertEquals(WirelessError.ERROR_BUSY, stillBusy.code)
    }
    original.station(attempt).close()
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
    var releaseClient: (() -> Unit)? = null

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

    override suspend fun groupClient(
      attempt: WirelessAttempt, remote: InetAddress, ssid: ByteArray, passphrase: ByteArray, release: () -> Unit,
    ): WirelessBinding {
      attempt.authorizeSideEffect()
      releaseClient = release
      error("Asynchronous client cleanup is outstanding")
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
