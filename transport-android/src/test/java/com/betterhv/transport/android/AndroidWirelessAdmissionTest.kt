package com.betterhv.transport.android

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

class AndroidWirelessAdmissionTest {
  @Test
  fun bothUnprovableFallbacksLeaveUsersGroupPrivate() = runBlocking {
    for (knownSystemOnly in listOf(true, false)) {
      val service = P2p()
      service.onGroup = { if (service.lookups == 1) null else other }
      service.onCreate = { throw GoConfigRejected() }
      val opened = runCatching { setup(service, knownSystemOnly) }
      assertEquals(TransportErrorCode.ERROR_UNSUPPORTED_MODE, opened.errorCode())
      awaitRelease(service)
      assertEquals(if (knownSystemOnly) 0 else 1, service.creates)
      assertEquals(0, service.publications)
      assertEquals(0, service.removes)
      assertEquals(1, service.closes)
    }
  }

  @Test
  fun successfulCreateDoesNotPublishReplacementGroupOrDeleteIt() = runBlocking {
    val service = P2p()
    service.onGroup = { if (service.lookups == 1) null else other }
    assertEquals(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, runCatching {
      setup(service, remaining = 220)
    }.errorCode())
    awaitRelease(service)
    assertEquals(1, service.creates)
    assertEquals(0, service.publications)
    assertEquals(0, service.removes)
  }

  @Test
  fun verifiedGroupPublishesRealNameAndClosesOnceAfterTransientQueryTimeout() = runBlocking {
    val service = P2p()
    val verifiedAgain = CompletableDeferred<Unit>()
    service.onGroup = {
      when (service.lookups) {
        1 -> null
        4 -> CompletableDeferred<GoGroup?>().await()
        5 -> owned.also { verifiedAgain.complete(Unit) }
        else -> owned
      }
    }
    service.onRemove = { service.onGroup = { null } }
    val binding = setup(service)
    withTimeout(2500) { verifiedAgain.await() }
    assertFalse(binding.isLost)
    assertEquals("Framework Device", service.name)
    assertArrayEquals(name.encodeToByteArray(), binding.ssid)
    assertArrayEquals(password.encodeToByteArray(), binding.passphrase)
    binding.close()
    binding.close()
    awaitRelease(service)
    assertEquals(1, service.removes)
    assertEquals(1, service.closes)
  }

  @Test
  fun replacementAfterPublicationIsNeverRemoved() = runBlocking {
    val service = P2p()
    service.onGroup = { if (service.lookups == 1) null else owned }
    val binding = setup(service)
    service.onGroup = { other }
    binding.close()
    awaitRelease(service)
    assertEquals(1, service.publications)
    assertEquals(0, service.removes)
    assertEquals(1, service.closes)
  }

  @Test
  fun cancellationQuarantinesLateGroupInfoAndKeepsReplacementIntact() = runBlocking {
    val service = P2p()
    val waiting = CompletableDeferred<Unit>()
    val late = CompletableDeferred<GoGroup?>()
    service.onGroup = {
      when (service.lookups) {
        1 -> null
        2 -> {
          waiting.complete(Unit)
          late.await()
        }
        else -> other
      }
    }
    val attempt = async { setup(service) }
    withTimeout(1500) { waiting.await() }
    attempt.cancelAndJoin()
    late.complete(owned)
    awaitRelease(service)
    assertEquals(0, service.publications)
    assertEquals(0, service.removes)
    assertEquals(1, service.closes)
  }

  @Test
  fun missingCreateCallbackRespectsSetupBudget() = runBlocking {
    val creating = P2p()
    val late = CompletableDeferred<Unit>()
    creating.onCreate = { late.await() }
    creating.onGroup = { if (creating.lookups == 1) null else owned }
    creating.onRemove = { creating.onGroup = { null } }
    assertEquals(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, runCatching {
      withTimeout(1500) { setup(creating, remaining = 150) }
    }.errorCode())
    late.complete(Unit)
    awaitRelease(creating)
    assertEquals(0, creating.publications)
    assertEquals(1, creating.removes)
  }

  @Test
  fun failedRemoveRechecksOwnershipBeforeRetrying() = runBlocking {
    for (replaced in listOf(false, true)) {
      val service = P2p()
      var group: GoGroup? = null
      service.onCreate = { group = owned }
      service.onGroup = { group }
      var queryBeforeFailure = 0
      service.onRemove = {
        assertFalse(service.released.isCompleted)
        if (service.removes == 1) {
          queryBeforeFailure = service.lookups
          if (replaced) group = other
          throw IllegalStateException("Framework refused first remove")
        }
        assertTrue(service.lookups > queryBeforeFailure)
        assertTrue(group === owned)
        group = null
      }
      val recovery = GoCleanupRecovery()
      setup(service, recovery = recovery).close()
      awaitRelease(service)
      assertEquals(if (replaced) 1 else 2, service.removes)
      assertEquals(if (replaced) other else null, group)
      assertEquals(1, service.closes)
      if (!replaced) openAndReleaseNextGroup(recovery)
    }
  }

  @Test
  fun missingRemoveCallbackHandsOffProofAndRetainsTheToken() = runBlocking {
    for (replaced in listOf(false, true)) {
      val recovery = GoCleanupRecovery()
      var group: GoGroup? = null
      val original = P2p()
      original.onCreate = { group = owned }
      original.onGroup = { group }
      original.onRemove = { CompletableDeferred<Unit>().await() }
      setup(original, recovery = recovery).close()
      withTimeout(4000) { original.closed.await() }
      assertTrue(group === owned)
      assertEquals(1, original.removes)
      assertFalse(original.released.isCompleted)

      val unavailable = P2p()
      unavailable.onGroup = { CompletableDeferred<GoGroup?>().await() }
      withTimeout(1000) { recovery.recover(150) { unavailable } }
      assertFalse(original.released.isCompleted)
      assertEquals(0, unavailable.removes)
      assertEquals(1, unavailable.closes)

      if (replaced) group = other
      val restored = P2p()
      restored.onGroup = { group }
      restored.onRemove = {
        assertTrue(group === owned)
        group = null
      }
      withTimeout(1500) { recovery.recover(1000) { restored } }
      awaitRelease(original)
      assertEquals(1, restored.closes)
      assertEquals(if (replaced) 0 else 1, restored.removes)
      assertEquals(if (replaced) other else null, group)
      if (!replaced) openAndReleaseNextGroup(recovery)
    }
  }

  @Test
  fun initialRemovalAcknowledgementKeepsOwnershipUntilAIsGone() = runBlocking {
    for (replacement in listOf(null, other)) {
      val service = P2p()
      service.onGroup = { if (service.lookups == 1) null else owned }
      val sawAAfterSuccess = service.acknowledgeRemovalWhileAStays()
      val binding = setup(service)
      binding.close()
      withTimeout(1500) { sawAAfterSuccess.await() }
      assertFalse(service.released.isCompleted)
      assertFalse(service.closed.isCompleted)

      service.onGroup = { replacement }
      awaitRelease(service)
      binding.close()
      assertEquals(1, service.releases)
      assertEquals(1, service.removes)
      assertEquals(1, service.closes)
    }
  }

  @Test
  fun recoveryAcknowledgementRetainsOwnershipOnUnconfirmedRemoval() = runBlocking {
    for (replacement in listOf(null, other)) {
      val recovery = GoCleanupRecovery()
      val original = P2p()
      original.onGroup = { if (original.lookups == 1) null else owned }
      val sawAAfterInitialSuccess = original.acknowledgeRemovalWhileAStays()
      setup(original, recovery = recovery).close()
      withTimeout(1500) { sawAAfterInitialSuccess.await() }
      assertFalse(original.released.isCompleted)
      withTimeout(4000) { original.closed.await() }
      assertEquals(1, original.removes)
      assertFalse(original.released.isCompleted)

      val unconfirmed = P2p()
      unconfirmed.onGroup = { owned }
      unconfirmed.onRemove = { unconfirmed.onGroup = { CompletableDeferred<GoGroup?>().await() } }
      withTimeout(1000) { recovery.recover(250) { unconfirmed } }
      assertEquals(1, unconfirmed.removes)
      assertEquals(1, unconfirmed.closes)
      assertFalse(original.released.isCompleted)

      val resumed = P2p()
      resumed.onGroup = { owned }
      val sawAAfterRecoverySuccess = resumed.acknowledgeRemovalWhileAStays()
      val attempt = async { recovery.recover(2000) { resumed } }
      withTimeout(1500) { sawAAfterRecoverySuccess.await() }
      assertFalse(original.released.isCompleted)
      assertFalse(resumed.closed.isCompleted)
      resumed.onGroup = { replacement }
      awaitRelease(original)
      attempt.await()
      assertEquals(1, original.releases)
      assertEquals(1, resumed.removes)
      assertEquals(1, resumed.closes)
      if (replacement == null) openAndReleaseNextGroup(recovery)
    }
  }

  private fun P2p.acknowledgeRemovalWhileAStays(): CompletableDeferred<Unit> {
    val observed = CompletableDeferred<Unit>()
    onRemove = {
      onGroup = {
        observed.complete(Unit)
        owned
      }
    }
    return observed
  }

  private suspend fun CoroutineScope.openAndReleaseNextGroup(recovery: GoCleanupRecovery) {
    recovery.recover(1000) { error("Retired group must not keep cleanup ownership") }
    val next = P2p()
    next.onGroup = { if (next.lookups == 1) null else owned }
    next.onRemove = { next.onGroup = { null } }
    setup(next, recovery = recovery).close()
    awaitRelease(next)
    assertEquals(1, next.creates)
    assertEquals(1, next.removes)
  }

  @Test
  fun permissionLossWakesBothStationWaitsAndRejectsLateAddresses() = runBlocking {
    for (networkSelected in listOf(false, true)) {
      val permission = AtomicBoolean(true)
      val lost = AtomicBoolean(false)
      val registered = CompletableDeferred<Unit>()
      val selection = StationSelection<String>({ lost.get() }) { lost.set(true) }
      var unregisters = 0
      val scope = CoroutineScope(coroutineContext + SupervisorJob())
      lateinit var registration: StationRegistration<String>
      registration = StationRegistration(selection, scope, { permission.get() }, { registration.close() }) {
        unregisters++
      }
      val open = async {
        runCatching {
          registration.open(10_000) {
            if (networkSelected) selection.select("chosen")
            registered.complete(Unit)
          }
        }
      }
      registered.await()
      assertFalse(lost.get())
      permission.set(false)
      val error = withTimeout(1500) { open.await() }.errorCode()
      assertEquals(TransportErrorCode.ERROR_PENDING_APPROVAL, error)
      assertTrue(lost.get())
      registration.close()
      assertEquals(1, unregisters)
      selection.select("chosen")
      selection.update("chosen", address, 2)
      assertNull(selection.bound)
    }
  }

  private suspend fun CoroutineScope.setup(
    service: P2p,
    systemOnly: Boolean = false,
    remaining: Long = 3000,
    recovery: GoCleanupRecovery = GoCleanupRecovery(),
  ) = UpgradeGo(service, CoroutineScope(coroutineContext + SupervisorJob()), { true }, {
    service.releases++
    service.released.complete(Unit)
  }, recovery).host(name, password, systemOnly, remaining, {}) { _, endpoint ->
    service.publications++
    service.name = endpoint.deviceName
  }

  private suspend fun awaitRelease(service: P2p) = withTimeout(4500) { service.released.await() }

  private fun Result<*>.errorCode() = (exceptionOrNull() as TransportException).code

  private class P2p : GoService {
    var lookups = 0
    var creates = 0
    var removes = 0
    var closes = 0
    var releases = 0
    var publications = 0
    var name: String? = null
    val released = CompletableDeferred<Unit>()
    val closed = CompletableDeferred<Unit>()
    var onGroup: suspend () -> GoGroup? = { null }
    var onCreate: suspend () -> Unit = {}
    var onRemove: suspend () -> Unit = {}

    override suspend fun group(): GoGroup? {
      lookups++
      return onGroup()
    }

    override suspend fun create(name: String, passphrase: String) {
      creates++
      onCreate()
    }

    override suspend fun endpoint(group: GoGroup) = GoEndpoint(address, 2, group.deviceName)

    override suspend fun remove() {
      removes++
      onRemove()
    }

    override fun close() {
      closes++
      closed.complete(Unit)
    }
  }

  private companion object {
    const val name = "DIRECT-BH-a01020304"
    const val password = "configured-password"
    val address: InetAddress = InetAddress.getLoopbackAddress()
    val owned = GoGroup(true, name, password, "group0", "owner", "Framework Device")
    val other = GoGroup(true, "DIRECT-ZZ-user", "user-secret", "group0", "owner", "Other")
  }
}

