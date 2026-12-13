package com.betterhv.peer.android

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress
import java.security.MessageDigest

internal class GoGroup(
  val owner: Boolean,
  val name: String?,
  val passphrase: String?,
  val interfaceName: String?,
  val deviceAddress: String?,
  val deviceName: String?,
  val frequencyMhz: Int = 0,
)

internal class GoEndpoint(
  val address: InetAddress,
  val index: Int,
  val deviceName: String?,
  val network: Long = 0L,
  val prefixLength: Int = 0,
)

internal interface GoService {
  suspend fun group(): GoGroup?
  suspend fun create(name: String, passphrase: String)
  suspend fun endpoint(group: GoGroup): GoEndpoint
  /** Returns when the framework has started removal. Group state confirms completion. */
  suspend fun remove()
  fun close()
}

internal class GoConfigRejected : IllegalStateException()

private const val GO_CLEANUP_MILLIS = 3000L

/** Holds cleanup ownership across requests while leaving the original P2P channel free to close. */
internal class GoCleanupRecovery(private val onRetained: () -> Unit = {}) {
  private val lock = Mutex()
  @Volatile private var pending: Pending? = null
  val hasPending: Boolean get() = pending != null

  internal fun retain(group: GoCleanupIdentity, released: () -> Unit) {
    pending = Pending(group, released)
    onRetained()
  }

  suspend fun recover(remainingMillis: Long, open: () -> GoService) {
    if (pending == null) return
    withTimeoutOrNull(remainingMillis.coerceAtMost(GO_CLEANUP_MILLIS)) {
      lock.withLock {
        val previous = pending ?: return@withLock
        val service = open()
        val restored = try {
          removeOwnedGroup(service, previous.group, waitForAppearance = false)
        } finally {
          service.close()
        }
        if (restored) {
          pending = null
          previous.released()
        }
      }
    }
  }

  private class Pending(val group: GoCleanupIdentity, val released: () -> Unit)
}

internal class GoCleanupIdentity(
  private val name: String,
  password: String,
  observed: GoGroup?,
) {
  private val passwordHash = hash(password)
  private val interfaceName = observed?.interfaceName
  private val deviceAddress = observed?.deviceAddress
  val wasObserved = observed != null

  fun matches(group: GoGroup): Boolean =
    group.owner && group.name == name && !group.interfaceName.isNullOrBlank() &&
      (interfaceName == null || (group.interfaceName == interfaceName && group.deviceAddress == deviceAddress)) &&
      group.passphrase?.let { MessageDigest.isEqual(passwordHash, hash(it)) } == true

  private fun hash(value: String): ByteArray {
    val bytes = value.encodeToByteArray()
    return try {
      MessageDigest.getInstance("SHA-256").digest(bytes)
    } finally {
      bytes.fill(0)
    }
  }
}

private class GoObservation(val group: GoGroup?)

private suspend fun GoService.query(): GoObservation? = withTimeoutOrNull(500) {
  try {
    GoObservation(group())
  } catch (_: SecurityException) {
    null
  } catch (_: IllegalStateException) {
    null
  }
}

private suspend fun removeOwnedGroup(
  service: GoService,
  identity: GoCleanupIdentity,
  waitForAppearance: Boolean,
): Boolean {
  var removalStarted = false
  while (true) {
    val observation = service.query()
    if (observation != null) {
      val group = observation.group
      if (group == null) {
        if (removalStarted || !waitForAppearance) return true
      } else {
        if (!identity.matches(group)) return true
        if (!removalStarted) removalStarted = service.startRemovingGroup()
      }
    }
    delay(100)
  }
}

private suspend fun GoService.startRemovingGroup(): Boolean = try {
  // removeGroup takes a channel. Call immediately after checking the group's identity.
  remove()
  true
} catch (cancelled: CancellationException) {
  throw cancelled
} catch (_: SecurityException) {
  false
} catch (_: IllegalStateException) {
  false
}

/** One dedicated framework channel and one unrepeatable group identity per generation. */
internal class UpgradeGo(
  private val service: GoService,
  private val scope: CoroutineScope,
  private val permission: () -> Boolean,
  private val released: () -> Unit,
  private val recovery: GoCleanupRecovery = GoCleanupRecovery(),
) {
  suspend fun host(
    name: String,
    password: String,
    requiresSystemName: Boolean,
    remainingMillis: Long,
    authorize: () -> Unit,
    publish: (GoGroup, GoEndpoint) -> Unit,
  ): WirelessBinding {
    var submitted = false
    var observed: GoGroup? = null
    var prepared: WirelessBinding? = null
    try {
      return withTimeoutOrNull(remainingMillis) {
        if (service.group() != null) androidWirelessError(WirelessError.ERROR_BUSY, "Wi-Fi Direct already in use")
        if (requiresSystemName) unsupportedGroup()
        requirePermission()
        authorize()
        submitted = true
        try {
          service.create(name, password)
        } catch (_: GoConfigRejected) {
          // The system overload supplies no create-to-group identity. Do not invoke it for an upgrade.
          unsupportedGroup()
        }
        while (observed == null) {
          requirePermission()
          val candidate = service.group()
          if (matches(candidate, name, password)) observed = candidate else delay(100)
        }
        val group = checkNotNull(observed)
        val endpoint = service.endpoint(group)
        requirePermission()
        if (!sameGroup(service.group(), group)) {
          androidWirelessError(WirelessError.ERROR_CONNECTION_REFUSED, "Wi-Fi Direct group changed during setup")
        }
        requirePermission()
        publish(group, endpoint)
        lease(group, endpoint, name, password).also { prepared = it }
      } ?: androidWirelessError(WirelessError.ERROR_CONNECTION_TIMEOUT, "Wi-Fi Direct setup timed out")
    } catch (failure: Throwable) {
      val binding = prepared
      when {
        binding != null -> binding.close()
        submitted -> clean(GoCleanupIdentity(name, password, observed))
        else -> finish()
      }
      throw failure
    }
  }

  private fun lease(group: GoGroup, endpoint: GoEndpoint, name: String, password: String): WirelessBinding {
    val secret = password.encodeToByteArray()
    val identity = GoCleanupIdentity(name, password, group)
    val frequency = group.frequencyMhz
    val binding = object : AndroidWirelessLease(permission) {
      override val localAddress = endpoint.address
      override val interfaceIndex = endpoint.index
      override val networkHandle = endpoint.network
      override val prefixLength = endpoint.prefixLength
      override val operatingFrequencyMhz = frequency
      override val ssid get() = name.encodeToByteArray()
      override val passphrase get() = secret.copyOf()

      override fun releaseResource() {
        secret.fill(0)
        clean(identity)
      }
    }
    scope.launch {
      while (!binding.isLost) {
        delay(500)
        binding.checkPermission()
        if (!binding.verifiedSourceUnchanged()) binding.invalidate()
        if (!binding.isLost) service.query()?.let {
          val current = it.group
          if (current == null || !identity.matches(current) || current.frequencyMhz != frequency) binding.invalidate()
        }
        if (binding.isLost) binding.close()
      }
    }
    return binding
  }

  private fun clean(identity: GoCleanupIdentity) {
    scope.launch {
      var removed = false
      try {
        removed = withTimeoutOrNull(GO_CLEANUP_MILLIS) {
          removeOwnedGroup(service, identity, waitForAppearance = !identity.wasObserved)
        } == true
      } finally {
        if (removed) {
          finish()
        } else {
          try {
            service.close()
          } finally {
            recovery.retain(identity, released)
            scope.cancel()
          }
        }
      }
    }
  }

  private fun finish() {
    try {
      service.close()
    } finally {
      released()
      scope.cancel()
    }
  }

  private fun requirePermission() {
    if (!permission()) androidWirelessError(WirelessError.ERROR_PENDING_APPROVAL, "Wi-Fi permission required")
  }

  private fun unsupportedGroup(): Nothing =
    androidWirelessError(WirelessError.ERROR_UNSUPPORTED_MODE, "Wi-Fi Direct requires identifiable group creation")

  private fun matches(group: GoGroup?, name: String, password: String): Boolean =
    group != null && group.owner && group.name == name && group.passphrase == password &&
      !group.interfaceName.isNullOrBlank()

  private fun sameGroup(current: GoGroup?, owned: GoGroup): Boolean =
    matches(current, checkNotNull(owned.name), checkNotNull(owned.passphrase)) &&
      current?.interfaceName == owned.interfaceName && current?.deviceAddress == owned.deviceAddress &&
      current?.frequencyMhz == owned.frequencyMhz
}

