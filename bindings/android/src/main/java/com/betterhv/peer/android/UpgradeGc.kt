package com.betterhv.peer.android

import java.net.Inet4Address
import java.net.InetAddress
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

internal class GcTarget(val ssid: String, val frequencyMhz: Int, val remote: Inet4Address)

internal data class GcGroup(
  val owner: Boolean,
  val name: String?,
  val frequencyMhz: Int,
  val interfaceName: String?,
  val ownerDevice: String?,
)

internal class GcObservation(
  val group: GcGroup?,
  val formed: Boolean,
  val owner: Boolean,
  val ownerAddress: InetAddress?,
)

internal data class GcEndpoint(val ipv4: P2pIpv4, val network: Long)

internal interface GcService : AutoCloseable {
  suspend fun observe(): GcObservation
  suspend fun endpoint(group: GcGroup, remote: Inet4Address): GcEndpoint?
  suspend fun connect(target: GcTarget, passphrase: String, authorize: () -> Unit, submitted: () -> Unit)
  suspend fun cancelConnect()
  suspend fun removeGroup()
}

/** A framework rejection can be followed by delivery of a late group callback. */
internal class GcConnectRejected : IllegalStateException()

private enum class GcOwnership { ABSENT, OWNED, OTHER, UNKNOWN }

internal class GcCleanupIdentity(private val target: GcTarget) {
  var observed: GcGroup? = null
    private set

  fun accepts(observation: GcObservation): GcGroup? {
    val group = observation.group ?: return null
    if (group.frequencyMhz != target.frequencyMhz || observation.ownerAddress != target.remote) return null
    return group.takeIf { ownership(observation) == GcOwnership.OWNED }
  }

  fun record(group: GcGroup) {
    if (observed == null) observed = group
  }

  fun contradicts(observation: GcObservation): Boolean {
    val group = observation.group ?: return false
    return ownership(observation) == GcOwnership.OTHER ||
      group.frequencyMhz > 0 && group.frequencyMhz != target.frequencyMhz ||
      observation.formed && (observation.owner ||
        observation.ownerAddress?.let { it != target.remote } == true)
  }

  private fun ownership(observation: GcObservation): GcOwnership {
    val group = observation.group
    if (group == null) return if (observation.formed) GcOwnership.UNKNOWN else GcOwnership.ABSENT
    if (group.owner || group.name != target.ssid) return GcOwnership.OTHER
    if (group.interfaceName.isNullOrBlank()) return GcOwnership.UNKNOWN
    val prior = observed
    if (prior != null && (group.interfaceName != prior.interfaceName ||
        prior.ownerDevice != null && group.ownerDevice != null && group.ownerDevice != prior.ownerDevice)) {
      return GcOwnership.OTHER
    }
    if (!observation.formed || observation.owner || observation.ownerAddress == null) return GcOwnership.UNKNOWN
    // A previously verified owner device on the same interface also identifies a group whose IP drifted.
    return if (observation.ownerAddress == target.remote ||
      prior?.ownerDevice != null && prior.ownerDevice == group.ownerDevice
    ) GcOwnership.OWNED else GcOwnership.OTHER
  }

  class Cleanup(private val identity: GcCleanupIdentity, private val original: GcService) {
    var rejected = false
    private var cancelled = false
    private var removalSubmitted = false

    suspend fun reconcile(service: GcService): Boolean = withTimeoutOrNull(3_000) {
      var emptySamples = 0
      while (true) {
        val observation = service.query()
        when (observation?.let(identity::ownership)) {
          GcOwnership.OTHER -> return@withTimeoutOrNull true
          GcOwnership.OWNED -> {
            emptySamples = 0
            observation.group?.let(identity::record)
            if (!removalSubmitted) removalSubmitted = frameworkAction { service.removeGroup() }
          }
          GcOwnership.ABSENT -> {
            if (identity.observed != null || removalSubmitted) return@withTimeoutOrNull true
            if (!cancelled && !rejected) cancelled = frameworkAction { original.cancelConnect() }
            // Reconcile a late group after the framework has accepted cancellation.
            if ((cancelled || rejected) && ++emptySamples >= 10) return@withTimeoutOrNull true
          }
          GcOwnership.UNKNOWN, null -> emptySamples = 0
        }
        delay(100)
      }
      @Suppress("UNREACHABLE_CODE")
      false
    } == true
  }
}

/** Retries in process scope while the old generation still holds radio admission. */
internal class GcCleanupRecovery(private val scope: CoroutineScope) {
  fun retain(
    cleanup: GcCleanupIdentity.Cleanup,
    open: () -> GcService,
    release: () -> Unit,
  ) {
    scope.launch {
      while (true) {
        delay(1_000)
        val restored = try {
          open().use { cleanup.reconcile(it) }
        } catch (cancelled: CancellationException) {
          throw cancelled
        } catch (_: Exception) {
          false
        }
        if (restored) {
          release()
          break
        }
      }
    }
  }
}

internal class UpgradeGc(
  private val service: GcService,
  private val scope: CoroutineScope,
  private val permission: () -> Boolean,
  private val attempt: WirelessAttempt,
  private val released: () -> Unit,
  private val recovery: GcCleanupRecovery,
  private val openRecovery: () -> GcService,
) {
  suspend fun join(target: GcTarget, passphrase: String): WirelessBinding {
    val identity = GcCleanupIdentity(target)
    val cleanup = GcCleanupIdentity.Cleanup(identity, service)
    var submitted = false
    var prepared: WirelessBinding? = null
    try {
      return withTimeoutOrNull(attempt.remainingMillis) {
        checkAdmitted()
        val existing = service.query()
          ?: androidWirelessError(WirelessError.ERROR_CONNECTION_REFUSED, "Wi-Fi Direct preflight unavailable")
        if (existing.group != null || existing.formed) {
          androidWirelessError(WirelessError.ERROR_BUSY, "Wi-Fi Direct already in use")
        }
        service.connect(target, passphrase, {
          checkAdmitted()
          attempt.authorizeSideEffect()
        }) {
          submitted = true
          attempt.stage("stage=gc_connect_submitted")
        }
        while (true) {
          checkAdmitted()
          val observation = service.query()
          val group = observation?.let(identity::accepts)
          if (group != null) {
            if (identity.observed == null) {
              identity.record(group)
              attempt.stage("stage=gc_group_observed frequency_mhz=${group.frequencyMhz}")
            }
            val endpoint = service.endpoint(group, target.remote)
            if (endpoint != null && endpoint.ipv4.covers(target.remote) &&
                service.query()?.let(identity::accepts) == group) {
              checkAdmitted()
              currentCoroutineContext().ensureActive()
              attempt.stage("stage=gc_ipv4_ready binding=${if (endpoint.network != 0L) "network" else "interface"}")
              return@withTimeoutOrNull lease(target, group, endpoint, identity, cleanup).also { prepared = it }
            }
          } else if (observation != null && identity.contradicts(observation)) {
            androidWirelessError(WirelessError.ERROR_INVALID_ENDPOINT, "Wi-Fi Direct group differs from authenticated offer")
          }
          delay(100)
        }
        @Suppress("UNREACHABLE_CODE")
        error("unreachable")
      } ?: androidWirelessError(WirelessError.ERROR_CONNECTION_TIMEOUT, "Wi-Fi Direct join timed out")
    } catch (failure: Throwable) {
      if (failure is GcConnectRejected) cleanup.rejected = true
      when {
        prepared != null -> prepared.close()
        submitted -> clean(cleanup)
        else -> finish(cleaned = false)
      }
      if (failure is GcConnectRejected) {
        androidWirelessError(WirelessError.ERROR_CONNECTION_REFUSED, "Wi-Fi Direct connect rejected")
      }
      throw failure
    }
  }

  private fun lease(
    target: GcTarget, group: GcGroup, endpoint: GcEndpoint, identity: GcCleanupIdentity,
    cleanup: GcCleanupIdentity.Cleanup,
  ): WirelessBinding {
    val binding = object : AndroidWirelessLease(permission) {
      override val localAddress = endpoint.ipv4.address
      override val interfaceIndex = endpoint.ipv4.index
      override val networkHandle = endpoint.network
      override val prefixLength = endpoint.ipv4.prefix
      override val remoteAddress = target.remote
      override val operatingFrequencyMhz = target.frequencyMhz
      override val ssid = null
      override val passphrase = null
      override fun releaseResource() = clean(cleanup)
    }
    scope.launch {
      while (!binding.isLost) {
        delay(350)
        val healthy = frameworkAction {
          check(permission() && attempt.uplinkPreserved())
          check(binding.verifiedSourceUnchanged())
          check(service.query()?.let(identity::accepts) == group)
          val current = service.endpoint(group, target.remote)
          check(current?.ipv4 == endpoint.ipv4)
          check(endpoint.network == 0L || current?.network == endpoint.network)
        }
        if (!healthy) binding.close()
      }
    }
    return binding
  }

  private fun checkAdmitted() {
    if (!permission() || !attempt.uplinkPreserved()) {
      androidWirelessError(WirelessError.ERROR_PENDING_APPROVAL, "Wi-Fi permission or original uplink lost")
    }
    if (attempt.remainingMillis == 0L) {
      androidWirelessError(WirelessError.ERROR_CONNECTION_TIMEOUT, "Wi-Fi Direct attempt expired")
    }
  }

  private fun clean(cleanup: GcCleanupIdentity.Cleanup) {
    scope.launch {
      if (cleanup.reconcile(service)) {
        finish(cleaned = true)
      } else {
        // Keep the original channel for cancelConnect; fresh channels only observe/remove.
        recovery.retain(cleanup, openRecovery) { finish(cleaned = true) }
        scope.cancel()
      }
    }
  }

  private fun finish(cleaned: Boolean) {
    try {
      service.close()
    } finally {
      try {
        if (cleaned) attempt.stage("stage=gc_cleanup_complete")
      } finally {
        released()
        scope.cancel()
      }
    }
  }
}

private suspend fun GcService.query(): GcObservation? = withTimeoutOrNull(600) {
  try {
    observe()
  } catch (cancelled: CancellationException) {
    throw cancelled
  } catch (_: Exception) {
    null
  }
}

private suspend fun frameworkAction(action: suspend () -> Unit): Boolean = try {
  action()
  true
} catch (cancelled: CancellationException) {
  throw cancelled
} catch (_: Exception) {
  false
}
