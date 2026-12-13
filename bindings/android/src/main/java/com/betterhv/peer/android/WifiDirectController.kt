package com.betterhv.peer.android

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.net.NetworkInterface
import java.net.Inet4Address
import java.security.SecureRandom
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

@JvmInline
internal value class GoNetworkNameLabel(val value: String) {
  init {
    require(value.length in 1..13 && value.all {
      it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '_' || it == '-'
    }) { "GO network name label must contain 1 to 13 ASCII letters, digits, underscores, or hyphens" }
  }
}

internal fun newGoCredentials(
  randomBytes: (ByteArray) -> Unit,
  networkNameLabel: GoNetworkNameLabel? = null,
): Pair<String, String> {
  fun hex(size: Int) = ByteArray(size).also(randomBytes).let { bytes ->
    try { bytes.joinToString("") { "%02x".format(it) } } finally { bytes.fill(0) }
  }
  val ssid = if (networkNameLabel == null) "DIRECT-BH-${hex(8)}"
    else "DIRECT-${hex(1)}-${networkNameLabel.value}-${hex(4)}"
  return ssid to hex(16)
}

internal class WifiDirectController(context: Context) : AutoCloseable {
  private val app = context.applicationContext
  private val manager = app.getSystemService(WifiP2pManager::class.java)
    ?: error("Wi-Fi Direct is unsupported")
  private val channel = manager.initialize(app, app.mainLooper, null)

  internal class HostedGroup(val deviceName: String, val frequencyMhz: Int)

  internal suspend fun hostedGroup(lease: AndroidLeaseDetails, ssid: String): HostedGroup =
    withTimeout(5_000L) {
      val service = upgradeGoService()
      val group = service.group()
      check(group != null && group.owner && group.name == ssid) { "Wi-Fi Direct group changed" }
      val endpoint = service.endpoint(group)
      check(endpoint.address == lease.endpoint(0).address && endpoint.index == lease.interfaceIndex) {
        "Wi-Fi Direct owner address changed"
      }
      val name = checkNotNull(endpoint.deviceName?.takeIf(String::isNotBlank)) {
        "Android did not report the Wi-Fi Direct device name"
      }
      HostedGroup(name, group.frequencyMhz)
    }

  internal suspend fun awaitGroupRemoval(ssid: String) = withTimeout(8_000L) {
    while (requestGroupInfo()?.let { it.isGroupOwner && it.networkName == ssid } == true) {
      delay(100)
    }
  }
  /** Creates a group on a dedicated channel for one upgrade generation. */
  @SuppressLint("MissingPermission")
  internal suspend fun ensureHostedGroup(
    attempt: WirelessAttempt,
    permission: () -> Boolean,
    released: () -> Unit,
    recovery: GoCleanupRecovery,
    networkNameLabel: GoNetworkNameLabel?,
  ): WirelessBinding {
    val service = upgradeGoService()
    val (ssid, passphrase) = newGoCredentials(SecureRandom()::nextBytes, networkNameLabel)
    return UpgradeGo(service, CoroutineScope(Dispatchers.IO + SupervisorJob()), permission, released, recovery).host(
      ssid, passphrase, Build.MODEL.equals("N10Pro", ignoreCase = true),
      attempt.remainingMillis, attempt::authorizeSideEffect,
    ) { _, _ -> }
  }

  @SuppressLint("MissingPermission")
  internal fun upgradeGoService(): GoService = object : GoService {
    private var requestedFrequency: Int? = null

    override suspend fun group() = requestGroupInfo()?.let {
      GoGroup(it.isGroupOwner, it.networkName, it.passphrase, it.`interface`,
        it.owner?.deviceAddress, it.owner?.deviceName, it.frequency)
    }

    override suspend fun create(name: String, passphrase: String) {
      @Suppress("DEPRECATION")
      val sta = app.getSystemService(android.net.wifi.WifiManager::class.java)?.connectionInfo
      requestedFrequency = sta?.takeIf { it.supplicantState == android.net.wifi.SupplicantState.COMPLETED }
        ?.frequency?.also { check(it > 0) { "Original Wi-Fi frequency unavailable" } }
      val config = WifiP2pConfig.Builder().setNetworkName(name).setPassphrase(passphrase)
        .apply { requestedFrequency?.let { setGroupOperatingFrequency(it) } }.enablePersistentMode(false).build()
      try {
        action { manager.createGroup(channel, config, it) }
      } catch (failure: WifiP2pOperationException) {
        if (failure.reason == WifiP2pManager.BUSY) {
          throw AndroidWirelessException(WirelessError.ERROR_BUSY, "Wi-Fi Direct in use")
        }
        throw GoConfigRejected()
      }
    }

    override suspend fun endpoint(group: GoGroup): GoEndpoint {
      check(requestedFrequency == null || group.frequencyMhz == requestedFrequency) {
        "Group frequency differs from the original Wi-Fi frequency"
      }
      val (address, networkInterface) = withTimeoutOrNull(5_000L) {
        // Some devices publish group info before the owner IP is assigned to its interface.
        var endpoint = ownerInterface(group)
        while (endpoint == null) {
          delay(100)
          endpoint = ownerInterface(group)
        }
        endpoint
      } ?: throw AndroidWirelessException(WirelessError.ERROR_INVALID_ENDPOINT, "Wi-Fi Direct owner interface unavailable")
      val name = group.deviceName?.takeIf(String::isNotBlank) ?: requestDeviceInfo()?.deviceName
      val network = app.getSystemService(ConnectivityManager::class.java)?.let { connectivity ->
        @Suppress("DEPRECATION")
        connectivity.allNetworks.firstOrNull { candidate ->
          val links = connectivity.getLinkProperties(candidate)
          links?.interfaceName == networkInterface.name && links.linkAddresses.any { it.address == address }
        }
      }
      val prefix = networkInterface.interfaceAddresses.singleOrNull { it.address == address }
        ?.networkPrefixLength?.toInt() ?: 0
      return GoEndpoint(address, networkInterface.index, name, network?.networkHandle ?: 0L, prefix)
    }

    override suspend fun remove() = action { manager.removeGroup(channel, it) }

    override fun close() = this@WifiDirectController.close()
  }

  @SuppressLint("MissingPermission")
  internal fun upgradeGcService(
    originalInterfaces: List<P2pIpv4>,
    originalNetworks: Set<Long>,
  ): GcService = object : GcService {
    override suspend fun observe(): GcObservation {
      val group = requestGroupInfo()?.let {
        val owner = it.owner?.deviceAddress?.lowercase()
          ?.takeUnless { device -> device == "02:00:00:00:00:00" || device == "00:00:00:00:00:00" }
        GcGroup(it.isGroupOwner, it.networkName, it.frequency, it.`interface`, owner)
      }
      val info = requestConnectionInfo()
      return GcObservation(group, info.groupFormed, info.isGroupOwner, info.groupOwnerAddress)
    }

    @Suppress("DEPRECATION")
    override suspend fun endpoint(group: GcGroup, remote: Inet4Address): GcEndpoint? {
      val ipv4 = P2pIpv4.current().filter { candidate ->
        candidate.name == group.interfaceName && candidate.index > 0 && candidate.covers(remote) &&
          originalInterfaces.none {
            it.name == candidate.name || it.index == candidate.index || it.address == candidate.address
          }
      }.singleOrNull() ?: return null
      val connectivity = app.getSystemService(ConnectivityManager::class.java) ?: return null
      val network = connectivity.allNetworks.filter { candidate ->
        val links = connectivity.getLinkProperties(candidate)
        candidate.networkHandle !in originalNetworks && links?.interfaceName == ipv4.name &&
          links.linkAddresses.any { it.address == ipv4.address && it.prefixLength == ipv4.prefix }
      }.singleOrNull()
      return GcEndpoint(ipv4, network?.networkHandle ?: 0L)
    }

    override suspend fun connect(
      target: GcTarget, passphrase: String, authorize: () -> Unit, submitted: () -> Unit,
    ) {
      val config = try {
        WifiP2pConfig.Builder().setNetworkName(target.ssid).setPassphrase(passphrase)
          .setGroupOperatingFrequency(target.frequencyMhz).enablePersistentMode(false).build()
      } catch (_: IllegalArgumentException) {
        androidWirelessError(WirelessError.ERROR_INVALID_ENDPOINT, "Invalid Wi-Fi Direct configuration")
      }
      try {
        action {
          authorize()
          manager.connect(channel, config, it)
          submitted()
        }
      } catch (_: WifiP2pOperationException) {
        throw GcConnectRejected()
      }
    }

    override suspend fun cancelConnect() = action { manager.cancelConnect(channel, it) }
    override suspend fun removeGroup() = action { manager.removeGroup(channel, it) }
    override fun close() = this@WifiDirectController.close()
  }

  private suspend fun ownerInterface(group: GoGroup): Pair<java.net.InetAddress, NetworkInterface>? {
    val info = requestConnectionInfo()
    if (!info.groupFormed || !info.isGroupOwner) return null
    val address = info.groupOwnerAddress ?: return null
    val networkInterface = group.interfaceName?.let(NetworkInterface::getByName) ?: return null
    return (address to networkInterface).takeIf { networkInterface.inetAddresses.toList().contains(address) }
  }

  @SuppressLint("MissingPermission")
  private suspend fun requestConnectionInfo(): WifiP2pInfo = suspendCancellableCoroutine { continuation ->
    manager.requestConnectionInfo(channel) { info -> continuation.resume(info) }
  }

  @SuppressLint("MissingPermission")
  private suspend fun requestDeviceInfo(): WifiP2pDevice? = suspendCancellableCoroutine { continuation ->
    manager.requestDeviceInfo(channel) { device -> continuation.resume(device) }
  }

  @SuppressLint("MissingPermission")
  private suspend fun requestGroupInfo(): WifiP2pGroup? = suspendCancellableCoroutine { continuation ->
    manager.requestGroupInfo(channel) { group -> continuation.resume(group) }
  }

  private suspend fun action(call: (WifiP2pManager.ActionListener) -> Unit): Unit =
    withTimeout(5_000L) {
      suspendCancellableCoroutine { continuation ->
        call(object : WifiP2pManager.ActionListener {
          override fun onSuccess() {
            if (continuation.isActive) continuation.resume(Unit)
          }

          override fun onFailure(reason: Int) {
            if (continuation.isActive) continuation.resumeWithException(WifiP2pOperationException(reason))
          }
        })
      }
    }

  override fun close() = channel.close()

  private class WifiP2pOperationException(val reason: Int) :
    IllegalStateException("Wi-Fi Direct operation failed: $reason")
}
