package com.betterhv.peer.android

import java.net.Inet4Address
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpgradeGcTest {
  @Test fun joinsOnlyTheAuthenticatedGroupAndWaitsForConfirmedCleanup() = runBlocking {
    Fixture().use { f ->
      val binding = f.join()
      assertEquals(f.target.remote, binding.remoteAddress)
      assertEquals(f.ipv4.address, binding.localAddress)
      assertEquals(7, binding.interfaceIndex)
      assertEquals(24, binding.prefixLength)
      assertEquals(5745, binding.operatingFrequencyMhz)
      assertEquals(0L, binding.networkHandle)
      assertNull(binding.passphrase)
      binding.close()
      f.awaitRelease()
      assertEquals(1, f.authorizations.get())
      assertEquals(1, f.removals.get())
      assertEquals(0, f.cancels.get())
      assertNull(f.state.group)
      assertEquals(listOf(
        "stage=gc_connect_submitted",
        "stage=gc_group_observed frequency_mhz=5745",
        "stage=gc_ipv4_ready binding=interface",
        "stage=gc_cleanup_complete",
      ), f.stages)
    }
  }

  @Test fun preexistingGroupIsBusyWithoutTouchingIt() = runBlocking {
    Fixture().use { f ->
      f.state = f.joined(f.group.copy(name = "DIRECT-unrelated"))
      val error = runCatching { f.join() }.exceptionOrNull() as AndroidWirelessException
      assertEquals(WirelessError.ERROR_BUSY, error.code)
      f.awaitRelease()
      assertEquals(0, f.authorizations.get())
      assertEquals(0, f.connects.get())
      assertEquals(0, f.cancels.get())
      assertEquals(0, f.removals.get())
      assertEquals("DIRECT-unrelated", f.state.group?.name)
    }
  }

  @Test fun wrongFrequencyWrongOwnerAndOffSubnetIpv4NeverPublish() = runBlocking {
    val badObservations: List<(Fixture) -> Unit> = listOf(
      { it.state = it.joined(it.group.copy(frequencyMhz = 5220)) },
      { it.state = it.joined(owner = ipv4("192.168.49.9")) },
      { it.state = it.joined(); it.endpoint = GcEndpoint(it.ipv4.copy(address = ipv4("192.168.50.2")), 0L) },
    )
    badObservations.forEachIndexed { index, wrong ->
      Fixture(timeoutMs = 350).use { f ->
        f.onConnect = { wrong(f) }
        val error = runCatching { f.join() }.exceptionOrNull() as AndroidWirelessException
        assertEquals(if (index == 2) WirelessError.ERROR_CONNECTION_TIMEOUT else WirelessError.ERROR_INVALID_ENDPOINT,
          error.code)
        f.awaitRelease()
        assertTrue(f.stages.none { it.startsWith("stage=gc_ipv4_ready") })
        assertEquals(0, f.cancels.get())
        assertEquals(if (index == 1) 0 else 1, f.removals.get())
      }
    }
  }

  @Test fun rejectedCredentialStillReconcilesALateGroup() = runBlocking {
    Fixture().use { f ->
      f.onConnect = { throw GcConnectRejected() }
      val error = runCatching { f.join() }.exceptionOrNull() as AndroidWirelessException
      assertEquals(WirelessError.ERROR_CONNECTION_REFUSED, error.code)
      assertFalse(f.released.isCompleted)
      f.state = f.joined()
      f.awaitRelease()
      assertEquals(1, f.removals.get())
      assertNull(f.state.group)
    }
  }

  @Test fun pendingNegotiationCancelsAndThenRemovesALateOwnedGroup() = runBlocking {
    Fixture(timeoutMs = 250).use { f ->
      f.onConnect = {}
      f.onCancel = { f.state = f.joined() }
      val error = runCatching { f.join() }.exceptionOrNull() as AndroidWirelessException
      assertEquals(WirelessError.ERROR_CONNECTION_TIMEOUT, error.code)
      f.awaitRelease()
      assertEquals(1, f.cancels.get())
      assertEquals(1, f.removals.get())
    }
  }

  @Test fun lossOfGroupFrequencyOwnerInterfacePermissionOrUplinkInvalidatesTheLease() = runBlocking {
    val faults: List<(Fixture) -> Unit> = listOf(
      { it.state = GcObservation(null, false, false, null) },
      { it.state = it.joined(it.group.copy(frequencyMhz = 5220)) },
      { it.state = it.joined(it.group.copy(ownerDevice = "ce:42:01:aa:ee:66"), ipv4("192.168.49.9")) },
      { it.state = it.joined(it.group, ipv4("192.168.49.9")) },
      { it.endpoint = it.endpoint?.copy(ipv4 = it.ipv4.copy(index = 11)) },
      { it.permitted.set(false) },
      { it.uplink.set(false) },
    )
    faults.forEachIndexed { index, fault ->
      Fixture().use { f ->
        val lease = f.join()
        fault(f)
        withTimeout(2_000) { lease.lost.first() }
        assertTrue(lease.isLost)
        f.awaitRelease()
        if (index == 2) {
          assertEquals(0, f.removals.get())
          assertEquals("ce:42:01:aa:ee:66", f.state.group?.ownerDevice)
        } else {
          assertEquals(if (index == 0) 0 else 1, f.removals.get())
        }
      }
    }
  }

  @Test fun unverifiableObservationRetainsAdmissionAcrossRecoveryAndLeavesForeignReplacementIntact() = runBlocking {
    val ownership = AndroidWirelessOwnership()
    val platform = Any()
    val secondPlatform = Any()
    Fixture(onRelease = ownership.acquire(platform)).use { f ->
      val lease = f.join()
      f.queryEnabled.set(false)
      lease.close()
      delay(3_200)
      assertFalse(f.released.isCompleted)
      val busy = runCatching { ownership.acquire(secondPlatform) }.exceptionOrNull() as AndroidWirelessException
      assertEquals(WirelessError.ERROR_BUSY, busy.code)
      assertEquals(0, f.removals.get())
      f.state = f.joined(f.group.copy(interfaceName = "p2p-new"))
      f.queryEnabled.set(true)
      f.awaitRelease()
      val releaseNewer = ownership.acquire(secondPlatform)
      try {
        assertEquals(0, f.removals.get())
        assertEquals("p2p-new", f.state.group?.interfaceName)
      } finally {
        releaseNewer()
      }
    }
  }

  @Test fun sourceFallbackRejectsAnOverlappingRouteOrTheWrongInterface() {
    val local = P2pIpv4("p2p0", 7, ipv4("192.168.49.2"), 24)
    val uplink = P2pIpv4("wlan0", 3, ipv4("192.168.10.9"), 24)
    val remote = ipv4("192.168.49.1")
    assertTrue(local.exclusive(listOf(local, uplink), remote))
    assertFalse(local.exclusive(listOf(uplink), remote))
    assertFalse(local.exclusive(listOf(local, uplink.copy(prefix = 16)), remote))
    assertFalse(local.exclusive(listOf(local, uplink.copy(address = ipv4("192.168.49.85"), prefix = 26)), null))
    assertFalse(local.exclusive(listOf(local, uplink), ipv4("192.168.50.1")))
  }

  private class Fixture(
    timeoutMs: Long = 2_500,
    onRelease: () -> Unit = {},
  ) : AutoCloseable {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val recovery = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    val target = GcTarget("DIRECT-test", 5745, ipv4("192.168.49.1"))
    val group = GcGroup(false, target.ssid, 5745, "p2p0", "ae:01:42:33:61:22")
    val ipv4 = P2pIpv4("p2p0", 7, ipv4("192.168.49.2"), 24)
    @Volatile var state = GcObservation(null, false, false, null)
    @Volatile var endpoint: GcEndpoint? = GcEndpoint(ipv4, 0L)
    val uplink = AtomicBoolean(true)
    val permitted = AtomicBoolean(true)
    val queryEnabled = AtomicBoolean(true)
    val authorizations = AtomicInteger()
    val connects = AtomicInteger()
    val cancels = AtomicInteger()
    val removals = AtomicInteger()
    val released = CompletableDeferred<Unit>()
    val stages = Collections.synchronizedList(mutableListOf<String>())
    var onConnect: () -> Unit = { state = joined() }
    var onCancel: () -> Unit = {}

    fun joined(group: GcGroup = this.group, owner: Inet4Address = target.remote) =
      GcObservation(group, true, false, owner)

    private fun service() = object : GcService {
      override suspend fun observe(): GcObservation {
        check(queryEnabled.get())
        return state
      }

      override suspend fun endpoint(group: GcGroup, remote: Inet4Address) = endpoint

      override suspend fun connect(
        target: GcTarget, passphrase: String, authorize: () -> Unit, submitted: () -> Unit,
      ) {
        authorize()
        connects.incrementAndGet()
        submitted()
        onConnect()
      }

      override suspend fun cancelConnect() { cancels.incrementAndGet(); onCancel() }
      override suspend fun removeGroup() { removals.incrementAndGet(); state = GcObservation(null, false, false, null) }
      override fun close() = Unit
    }

    private val gc = UpgradeGc(
      service(), scope, permitted::get,
      WirelessAttempt({ timeoutMs }, target.frequencyMhz, true, uplink::get, { stages.add(it) }) {
        check(authorizations.incrementAndGet() == 1)
      },
      { onRelease(); released.complete(Unit) }, GcCleanupRecovery(recovery), ::service,
    )

    suspend fun join(): WirelessBinding = gc.join(target, "fixture-passphrase")
    suspend fun awaitRelease() { withTimeout(5_000) { released.await() } }
    override fun close() { scope.cancel(); recovery.cancel() }
  }
}

private fun ipv4(address: String): Inet4Address = InetAddress.getByName(address) as Inet4Address
