package com.betterhv.peer.android

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicReference

internal enum class WirelessError {
  ERROR_BUSY, ERROR_CONNECTION_REFUSED, ERROR_CONNECTION_TIMEOUT, ERROR_INVALID_ENDPOINT,
  ERROR_PENDING_APPROVAL, ERROR_UNSUPPORTED_MODE,
}

internal class AndroidWirelessException(val code: WirelessError, message: String) : IllegalStateException(message)

internal class WirelessAttempt(
  private val remaining: () -> Long,
  private val authorize: () -> Unit,
) {
  val remainingMillis: Long get() = remaining()
  fun authorizeSideEffect() = authorize()
}

internal interface AndroidWirelessBackend {
  fun hasPermission(): Boolean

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

internal class AndroidWirelessAdmission(private val backend: AndroidWirelessBackend) {
  private val owner = AtomicReference<Any?>()

  suspend fun prepare(
    attempt: WirelessAttempt,
    role: AndroidWifiRole,
    remote: ByteArray?,
    ssid: ByteArray?,
    password: ByteArray?,
  ): WirelessBinding {
    if (!backend.hasPermission()) {
      androidWirelessError(WirelessError.ERROR_PENDING_APPROVAL, "Wi-Fi permission required")
    }
    val token = Any()
    if (!owner.compareAndSet(null, token)) {
      androidWirelessError(WirelessError.ERROR_BUSY, "Android wireless is busy")
    }
    val release: () -> Unit = { owner.compareAndSet(token, null) }
    if (role == AndroidWifiRole.GROUP_OWNER) return backend.host(attempt, release)
    return try {
      backend.station(attempt, InetAddress.getByAddress(requireNotNull(remote)),
        requireNotNull(ssid), requireNotNull(password), release)
    } catch (failure: Throwable) {
      release()
      throw failure
    }
  }
}

internal class SystemAndroidWireless(private val context: Context) : AndroidWirelessBackend {
  private val cleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val recovery: GoCleanupRecovery = GoCleanupRecovery(::retryCleanup)

  // Recovery belongs to the original authorized GO generation. New attempts see Busy
  // until its group identity is confirmed gone; they cannot trigger any removal.
  private fun retryCleanup() {
    cleanupScope.launch {
      while (recovery.hasPending) {
        delay(1_000L)
        if (!hasPermission()) continue
        try {
          recovery.recover(3_000L) { WifiDirectController(context).upgradeGoService() }
        } catch (failure: Exception) {
          if (failure is CancellationException) throw failure
          // A transient framework failure keeps ownership and retries on a fresh channel.
        }
      }
    }
  }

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

internal fun androidWirelessError(code: WirelessError, message: String): Nothing =
  throw AndroidWirelessException(code, message)

