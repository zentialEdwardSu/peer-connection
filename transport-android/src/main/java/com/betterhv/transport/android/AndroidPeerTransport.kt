package com.betterhv.transport.android

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.spi.WirelessAttempt
import com.betterhv.transport.core.spi.WirelessBinding
import com.betterhv.transport.core.spi.WirelessDriver
import com.betterhv.transport.core.spi.WirelessImpact
import com.betterhv.transport.core.spi.registerWireless
import com.betterhv.transport.core.spi.requestWireless
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Registers the Android wireless provider before the host creates its runtime endpoints.
 * [verifiedModes] is the host's allowlist of Android/device combinations that passed hardware tests.
 */
class AndroidPeerTransport(
  context: Context,
  scope: CoroutineScope,
  private val runtime: TransportRuntime,
  allowUplinkChange: suspend (Int) -> Boolean = { false },
  verifiedModes: Set<Int> = emptySet(),
) : AutoCloseable {
  private val closed = AtomicBoolean()
  private val app = context.applicationContext
  private val driver = AndroidWirelessDriver(SystemAndroidWireless(app), allowUplinkChange, verifiedModes)
  private val registration = if (driver.modes != 0) runtime.registerWireless(driver) else null
  init {
    scope.coroutineContext[Job]?.invokeOnCompletion { close() }
  }

  suspend fun request(peer: PeerConnection<*>, mode: Int) {
    if (closed.get()) androidWirelessError(TransportErrorCode.ERROR_CANCELLED, "Android wireless provider closed")
    // A request for GC requires Windows to name the selected AEP and initiate mode 3.
    if (mode !in 1..2 || !driver.enabled(mode)) {
      androidWirelessError(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Android wireless mode unavailable")
    }
    runtime.requestWireless(peer, if (mode == 1) 2 else 3, mode == 1, mode)
  }

  override fun close() {
    if (!closed.compareAndSet(false, true)) return
    registration?.close()
  }
}

internal class AndroidWirelessDriver(
  private val backend: AndroidWirelessBackend,
  private val allowUplinkChange: suspend (Int) -> Boolean,
  verifiedModes: Set<Int>,
) : WirelessDriver {
  private val enabledModes = verifiedModes.toSet().apply { require(all { it in 1..3 }) }
  private val owner = AtomicReference<Any>()
  override val modes = (if (1 in enabledModes || 3 in enabledModes) 2 else 0) or
    (if (2 in enabledModes) 16 else 0)

  fun enabled(mode: Int): Boolean = modes != 0 && mode in enabledModes

  override suspend fun preflight(attempt: WirelessAttempt): WirelessImpact {
    demandPermission()
    val consent = allowUplinkChange(attempt.localDriver)
    return WirelessImpact(true, !attempt.listen, consent)
  }

  override suspend fun prepare(
    attempt: WirelessAttempt,
    remote: InetAddress?,
    ssid: ByteArray?,
    passphrase: ByteArray?,
  ): WirelessBinding {
    demandPermission()
    if (owner.get() != null) backend.recoverHost(attempt.remainingMillis)
    val token = Any()
    if (!owner.compareAndSet(null, token)) androidWirelessError(TransportErrorCode.ERROR_BUSY, "Android wireless busy")
    val release: () -> Unit = { owner.compareAndSet(token, null) }
    if (attempt.listen && attempt.wireMode == 2 && modes and 2 != 0) {
      return backend.host(attempt, release)
    }
    try {
      return if (!attempt.listen && attempt.wireMode == 3 && modes and 16 != 0) {
        backend.station(attempt, requireNotNull(remote), requireNotNull(ssid), requireNotNull(passphrase), release)
      } else {
        androidWirelessError(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Android wireless role unavailable")
      }
    } catch (failure: Throwable) {
      release()
      throw failure
    }
  }

  private fun demandPermission() {
    if (!backend.hasPermission()) {
      androidWirelessError(TransportErrorCode.ERROR_PENDING_APPROVAL, "Wi-Fi permission required")
    }
  }
}

internal interface AndroidWirelessBackend {
  fun hasPermission(): Boolean
  suspend fun recoverHost(remainingMillis: Long) = Unit

  /** Owns [release] from entry, including while cleaning up a failed preparation. */
  suspend fun host(attempt: WirelessAttempt, release: () -> Unit): WirelessBinding

  suspend fun station(
    attempt: WirelessAttempt,
    remote: InetAddress,
    ssid: ByteArray,
    passphrase: ByteArray,
    release: () -> Unit,
  ): WirelessBinding
}

private class SystemAndroidWireless(private val context: Context) : AndroidWirelessBackend {
  private val recovery = GoCleanupRecovery()

  override suspend fun recoverHost(remainingMillis: Long) =
    recovery.recover(remainingMillis) { WifiDirectController(context).upgradeGoService() }

  override suspend fun host(attempt: WirelessAttempt, release: () -> Unit): WirelessBinding {
    val controller = try {
      WifiDirectController(context)
    } catch (failure: Throwable) {
      release()
      throw failure
    }
    return controller.ensureHostedGroup(attempt, ::hasPermission, release, recovery)
  }

  override suspend fun station(
    attempt: WirelessAttempt,
    remote: InetAddress,
    ssid: ByteArray,
    passphrase: ByteArray,
    release: () -> Unit,
  ): WirelessBinding = openSpecifierLease(context, attempt, remote, ssid, passphrase, ::hasPermission, release)

  override fun hasPermission(): Boolean {
    fun granted(permission: String) = context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    if (Build.VERSION.SDK_INT >= 33 && !granted(Manifest.permission.NEARBY_WIFI_DEVICES)) return false
    if (!granted(Manifest.permission.ACCESS_FINE_LOCATION)) return false
    return context.getSystemService(LocationManager::class.java)?.isLocationEnabled == true
  }
}

internal fun androidWirelessError(code: TransportErrorCode, message: String): Nothing =
  throw TransportException(code, message)
