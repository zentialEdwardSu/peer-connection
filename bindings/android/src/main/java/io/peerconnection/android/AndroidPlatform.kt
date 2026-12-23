package io.peerconnection.android

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.SystemClock
import java.io.File
import java.net.Inet4Address
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext

/** Identifies one permission/consent prompt and the requested local radio role. */
data class WirelessApproval(val requestId: Long, val generation: Long, val role: AndroidWifiRole)

enum class AndroidWifiRole(internal val capabilityFlag: Int) {
  GROUP_OWNER(1), STATION(2), GROUP_CLIENT(8),
}
enum class AndroidBleRole { CENTRAL, PERIPHERAL }

internal class AndroidPlatform(
  context: Context,
  private val consent: suspend (WirelessApproval) -> Boolean,
  private val protection: AndroidIdentityProtection,
  private val preserveUplink: Boolean = false,
  awaitRadioStop: Boolean = false,
  unsubscribeOnDisconnect: Boolean = false,
  private val uplinkPreserved: () -> Boolean = { true },
  private val wirelessStage: (String) -> Unit = {},
  goNetworkNameLabel: GoNetworkNameLabel? = null,
  private val handoffRoutes: AndroidHandoffRoutes? = null,
) : AutoCloseable {
  companion object {
    private const val PRESERVE_UPLINK = 4
    private const val DUAL_DISCOVERY = 16

    fun nearby(
      context: Context,
      wrappingKeyAlias: String,
      goNetworkNameLabel: String?,
      consent: suspend (WirelessApproval) -> Boolean,
    ): AndroidPlatform {
      require(wrappingKeyAlias.isNotBlank())
      val routes = AndroidHandoffRoutes(context.applicationContext)
      return AndroidPlatform(context, consent, AndroidIdentityProtection(wrappingKeyAlias),
        preserveUplink = true, awaitRadioStop = true, unsubscribeOnDisconnect = true,
        uplinkPreserved = routes::preserved, goNetworkNameLabel = goNetworkNameLabel?.let(::GoNetworkNameLabel),
        handoffRoutes = routes)
    }

    @JvmStatic fun forRust(context: Context, library: String): AndroidPlatform {
      NativeLibrary.load(library)
      // The Rust driver obtains consent directly from its caller.
      return nearby(context, DEFAULT_WRAPPING_KEY_ALIAS, null) { false }
    }
  }

  fun handoffEnvironment() = AndroidHandoffEnvironment(this, checkNotNull(handoffRoutes))

  fun nearbyFlags(verifiedRoles: Int): Int =
    (verifiedRoles and (AndroidWifiRole.GROUP_OWNER.capabilityFlag or handoffClientFlags())) or PRESERVE_UPLINK or DUAL_DISCOVERY

  fun rustFlags(verifiedRoles: Int): Int = nearbyFlags(
    if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT)) verifiedRoles else 0
  )

  fun identityDirectory(name: String): String {
    require(name.isNotBlank() && name != "." && name != ".." && '/' !in name && '\\' !in name)
    return File(context.noBackupFilesDir, name).absolutePath
  }

  @SuppressLint("MissingPermission")
  fun nearbySources(): Int {
    val bleReady = runCatching {
      TransportPermissions.nearbyRuntimePermissions(context).none {
        (it.startsWith("android.permission.BLUETOOTH_") || it == Manifest.permission.ACCESS_FINE_LOCATION) &&
          context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED
      } && rfcommAdapter()?.isEnabled == true &&
        context.getSystemService(LocationManager::class.java)?.isLocationEnabled == true
    }.getOrDefault(false)
    if (!bleReady) return 0
    return if (TransportPermissions.hasAllHostPermissions(context) && TransportPermissions.hasAllClientPermissions(context)) 3 else 1
  }

  fun nearbyLan(): NativeNearbyLan? {
    if (TransportPermissions.missingLocalNetworkPermissions(context).isNotEmpty()) return null
    NativeNearbyLan.open(context, null)?.let { return it }
    val active = AndroidNetworkInfoProvider(context).current().endpoint?.address as? Inet4Address ?: return null
    return NativeNearbyLan.open(context, active)
  }

  private data class Request(val id: Long, val generation: Long)

  private val context = context.applicationContext
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val backend = SystemAndroidWireless(this.context, goNetworkNameLabel)
  private val approvals = ConcurrentHashMap<Request, Job>()
  private val jobs = ConcurrentHashMap<Request, Job>()
  private val leases = ConcurrentHashMap<Request, WirelessBinding>()
  private val admission = AndroidWirelessAdmission(backend, SystemAndroidWireless.ownership)
  private val bleController = lazy { AndroidBleController(this.context, scope, unsubscribeOnDisconnect, awaitRadioStop) }
  private val ble by bleController

  fun rfcommAdapter(): BluetoothAdapter? = context.getSystemService(BluetoothManager::class.java)?.adapter

  fun bleStart(handle: Long, generation: Long, role: Int, hint: ByteArray?) =
    ble.start(handle, generation, AndroidBleRole.entries[role], hint)

  fun bleStartDiscovery(handle: Long, generation: Long, role: Int, hint: ByteArray?) =
    ble.start(handle, generation, AndroidBleRole.entries[role], hint, dynamic = true)

  fun bleStop(generation: Long) = ble.stop(generation)
  fun bleConnect(generation: Long, candidate: Long) = ble.connect(generation, candidate)
  fun bleConnectDiscovered(generation: Long, candidate: Long, hint: ByteArray) = ble.connect(generation, candidate, hint)
  fun bleWrite(generation: Long, link: Long, data: ByteArray) = ble.write(generation, link, data)
  fun bleDisconnect(generation: Long, link: Long) = ble.disconnect(generation, link)

  fun wirelessPermitted() = backend.hasPermission()

  fun handoffClientFlags(): Int =
    (if (backend.supportsGroupClient()) AndroidWifiRole.GROUP_CLIENT.capabilityFlag else 0) or
      (if (backend.supportsLocalOnlyConcurrency()) AndroidWifiRole.STATION.capabilityFlag else 0)

  fun requestApproval(handle: Long, id: Long, generation: Long, role: Int) {
    launchRequest(approvals, Request(id, generation)) {
      var approved = false
      try {
        approved = kotlinx.coroutines.withContext(Dispatchers.Main.immediate) {
          consent(WirelessApproval(id, generation, AndroidWifiRole.entries[role]))
        } && backend.hasPermission()
      } catch (failure: Exception) {
        if (failure is CancellationException) throw failure
      } finally {
        NativeBridge.approved(handle, id, generation, approved)
      }
    }
  }

  fun requestWireless(
    handle: Long,
    id: Long,
    generation: Long,
    role: Int,
    remaining: Long,
    frequencyMhz: Int,
    remote: ByteArray?,
    ssid: ByteArray?,
    passphrase: ByteArray?,
  ) {
    val request = Request(id, generation)
    val deadline = SystemClock.elapsedRealtime() + remaining
    launchRequest(jobs, request) {
      var lease: WirelessBinding? = null
      var published = false
      try {
        val attempt = WirelessAttempt(
          { (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0) }, frequencyMhz, preserveUplink,
          uplinkPreserved, wirelessStage,
        ) {
          check(uplinkPreserved()) { "Original uplink changed" }
          check(NativeBridge.authorizeWireless(handle, id, generation)) { "Wireless attempt expired or was cancelled" }
        }
        lease = admission.prepare(attempt, AndroidWifiRole.entries[role], remote, ssid, passphrase)
        passphrase?.fill(0)
        coroutineContext.ensureActive()
        check(!lease.isLost && backend.hasPermission() && uplinkPreserved() && attempt.remainingMillis > 0) {
          "Wireless lease is no longer admissible"
        }
        leases[request] = lease
        val credential = lease.passphrase
        try {
          published = NativeBridge.wirelessReady(handle, id, generation, lease.localAddress.address,
            lease.interfaceIndex, lease.networkHandle, lease.operatingFrequencyMhz, lease.prefixLength,
            lease.remoteAddress?.address, lease.ssid, credential)
        } finally {
          credential?.fill(0)
        }
        if (published) {
          lease.lost.first()
          NativeBridge.wirelessLost(handle, id, generation)
        }
      } catch (failure: Throwable) {
        if (failure is CancellationException) throw failure
        if (!published) NativeBridge.wirelessFailed(handle, id, generation,
          (failure as? AndroidWirelessException)?.code?.ordinal ?: -1)
      } finally {
        passphrase?.fill(0)
        leases.remove(request)?.close()
        lease?.close()
      }
    }
  }

  suspend fun awaitWirelessIdle() = admission.awaitIdle()

  fun verifyP2pSource(id: Long, generation: Long): Boolean {
    val lease = leases[Request(id, generation)] as? AndroidWirelessLease ?: return false
    if (lease.networkHandle != 0L || lease.isLost || !backend.hasPermission() || !uplinkPreserved()) return false
    return lease.requireVerifiedSource() && !lease.isLost && uplinkPreserved()
  }

  fun wirelessSocketBinding(binding: Int) {
    val label = when (binding) {
      0 -> "network"
      1 -> "interface"
      2 -> "source_verified"
      else -> return
    }
    wirelessStage("stage=wireless_socket_binding binding=$label")
  }

  fun cancelWireless(id: Long, generation: Long) {
    val request = Request(id, generation)
    approvals.remove(request)?.cancel()
    jobs.remove(request)?.cancel()
    leases.remove(request)?.close()
  }

  private fun launchRequest(jobs: ConcurrentHashMap<Request, Job>, request: Request, operation: suspend () -> Unit) {
    val job = scope.launch(start = CoroutineStart.LAZY) { operation() }
    if (jobs.putIfAbsent(request, job) != null) {
      job.cancel()
      error("Duplicate wireless request")
    }
    job.invokeOnCompletion { jobs.remove(request, job) }
    job.start()
  }

  fun protect(data: ByteArray): ByteArray = protection.protect(data)
  fun unprotect(data: ByteArray): ByteArray = protection.unprotect(data)

  override fun close() {
    if (bleController.isInitialized()) ble.close()
    scope.cancel()
    leases.values.forEach(WirelessBinding::close)
    leases.clear()
    handoffRoutes?.close()
  }
}
