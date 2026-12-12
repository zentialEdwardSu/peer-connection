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
import java.security.SecureRandom
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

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
  ): WirelessBinding {
    val service = upgradeGoService()
    val nonce = ByteArray(16).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) }
    return UpgradeGo(service, CoroutineScope(Dispatchers.IO + SupervisorJob()), permission, released, recovery).host(
      "DIRECT-BH-${nonce.take(16)}", nonce, Build.MODEL.equals("N10Pro", ignoreCase = true),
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
      return GoEndpoint(address, networkInterface.index, name, network?.networkHandle ?: 0L)
    }

    override suspend fun remove() = action { manager.removeGroup(channel, it) }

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
