package com.betterhv.peer.android

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.os.Build
import android.net.wifi.WifiManager
import android.net.wifi.p2p.WifiP2pManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.net.Inet4Address
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first

internal enum class WirelessError {
  ERROR_BUSY, ERROR_CONNECTION_REFUSED, ERROR_CONNECTION_TIMEOUT, ERROR_INVALID_ENDPOINT,
  ERROR_PENDING_APPROVAL, ERROR_UNSUPPORTED_MODE,
}

internal class AndroidWirelessException(val code: WirelessError, message: String) : IllegalStateException(message)

internal class WirelessAttempt(
  private val remaining: () -> Long,
  val frequencyMhz: Int = 0,
  val preserveUplink: Boolean = false,
  val uplinkPreserved: () -> Boolean = { true },
  val stage: (String) -> Unit = {},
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

  /** Takes ownership of release, including after a submitted join fails. */
  suspend fun groupClient(
    attempt: WirelessAttempt,
    remote: InetAddress,
    ssid: ByteArray,
    passphrase: ByteArray,
    release: () -> Unit,
  ): WirelessBinding
}

internal class AndroidWirelessOwnership {
  private class Owner(val admission: Any)
  private val owner = MutableStateFlow<Owner?>(null)

  fun acquire(admission: Any): () -> Unit {
    val token = Owner(admission)
    if (!owner.compareAndSet(null, token)) {
      androidWirelessError(WirelessError.ERROR_BUSY, "Android wireless is busy")
    }
    return { owner.compareAndSet(token, null) }
  }

  suspend fun awaitIdle(admission: Any) { owner.first { it?.admission !== admission } }
}

internal class AndroidWirelessAdmission(
  private val backend: AndroidWirelessBackend,
  private val ownership: AndroidWirelessOwnership = AndroidWirelessOwnership(),
) {
  suspend fun awaitIdle() = ownership.awaitIdle(this)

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
    if (role == AndroidWifiRole.GROUP_OWNER) return backend.host(attempt, ownership.acquire(this))
    val target = InetAddress.getByAddress(requireNotNull(remote))
    val name = requireNotNull(ssid)
    val credential = requireNotNull(password)
    val release = ownership.acquire(this)
    if (role == AndroidWifiRole.GROUP_CLIENT) {
      return backend.groupClient(attempt, target, name, credential, release)
    }
    return try {
      backend.station(attempt, target, name, credential, release)
    } catch (failure: Throwable) {
      release()
      throw failure
    }
  }
}

internal class SystemAndroidWireless(
  private val context: Context,
  private val goNetworkNameLabel: GoNetworkNameLabel?,
) : AndroidWirelessBackend {
  private val recovery: GoCleanupRecovery = GoCleanupRecovery(::retryCleanup)

  companion object {
    val ownership = AndroidWirelessOwnership()
    private val cleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val gcRecovery = GcCleanupRecovery(cleanupScope)
  }

  fun supportsGroupClient(): Boolean = Build.VERSION.SDK_INT >= 29 &&
    context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT) &&
    context.getSystemService(WifiP2pManager::class.java) != null

  fun supportsLocalOnlyConcurrency(): Boolean = Build.VERSION.SDK_INT >= 31 &&
    context.getSystemService(WifiManager::class.java)?.isStaConcurrencyForLocalOnlyConnectionsSupported == true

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
    return controller.ensureHostedGroup(attempt, ::hasPermission, release, recovery, goNetworkNameLabel)
  }

  override suspend fun station(
    attempt: WirelessAttempt,
    remote: InetAddress,
    ssid: ByteArray,
    passphrase: ByteArray,
    release: () -> Unit,
  ): WirelessBinding {
    if (attempt.preserveUplink && !supportsLocalOnlyConcurrency()) {
      androidWirelessError(WirelessError.ERROR_UNSUPPORTED_MODE, "Concurrent local-only Wi-Fi is unavailable")
    }
    return openSpecifierLease(context, attempt, remote, ssid, passphrase, ::hasPermission, release)
  }

  @Suppress("DEPRECATION")
  override suspend fun groupClient(
    attempt: WirelessAttempt, remote: InetAddress, ssid: ByteArray, passphrase: ByteArray, release: () -> Unit,
  ): WirelessBinding {
    val (target, credential, open) = try {
      if (!attempt.preserveUplink || !supportsGroupClient()) {
        androidWirelessError(WirelessError.ERROR_UNSUPPORTED_MODE, "Native Wi-Fi Direct client unavailable")
      }
      if (!hasPermission() || !attempt.uplinkPreserved()) {
        androidWirelessError(WirelessError.ERROR_PENDING_APPROVAL, "Wi-Fi permission or original uplink lost")
      }
      val owner = remote as? Inet4Address
        ?: androidWirelessError(WirelessError.ERROR_INVALID_ENDPOINT, "Wi-Fi Direct owner requires IPv4")
      val name = ssid.decodeToString()
      val credential = passphrase.decodeToString()
      if (!name.startsWith("DIRECT-") || attempt.frequencyMhz <= 0) {
        androidWirelessError(WirelessError.ERROR_INVALID_ENDPOINT, "Invalid authenticated Wi-Fi Direct offer")
      }
      val manager = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
      val originalNetworks = manager.allNetworks.map { it.networkHandle }.toSet()
      val originalInterfaces = P2pIpv4.current()
      val open = { WifiDirectController(context).upgradeGcService(originalInterfaces, originalNetworks) }
      Triple(GcTarget(name, attempt.frequencyMhz, owner), credential, open)
    } catch (failure: Throwable) {
      release()
      throw failure
    }
    val service = try {
      open()
    } catch (failure: Throwable) {
      release()
      throw failure
    }
    return UpgradeGc(service, CoroutineScope(SupervisorJob() + Dispatchers.IO), ::hasPermission,
      attempt, release, gcRecovery, open).join(target, credential)
  }

  override fun hasPermission(): Boolean {
    fun granted(permission: String) = context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    if (Build.VERSION.SDK_INT >= 33 && !granted(Manifest.permission.NEARBY_WIFI_DEVICES)) return false
    if (!granted(Manifest.permission.ACCESS_FINE_LOCATION)) return false
    return context.getSystemService(LocationManager::class.java)?.isLocationEnabled == true
  }
}

internal fun androidWirelessError(code: WirelessError, message: String): Nothing =
  throw AndroidWirelessException(code, message)

