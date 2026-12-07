package com.betterhv.transport.android

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.util.Log
import com.betterhv.transport.core.TransportErrorCode
import kotlinx.coroutines.CompletableDeferred
import com.betterhv.transport.core.p2p.P2pGroupPolicy
import com.betterhv.transport.core.spi.WirelessAttempt
import com.betterhv.transport.core.spi.WirelessBinding
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.security.SecureRandom
import java.net.NetworkInterface
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

data class WifiDirectSession(
  val groupOwnerAddress: String,
  val localDeviceAddress: String?,
  val ownerDeviceName: String?,
  val isGroupOwner: Boolean,
  val localIpAddress: String? = null,
  val networkName: String? = null,
  val passphrase: String? = null,
)

private const val GROUP_OWNER_CAPABILITY = 1

class WifiDirectController(
  context: Context,
  pairingKey: ByteArray? = null,
  private val groupPolicy: P2pGroupPolicy = P2pGroupPolicy(),
) : HostedGroupDriver {
  /** Derives the hosted group's SSID/passphrase; set per peer before [ensureHostedGroup]. */
  @Volatile override var pairingKey: ByteArray? = pairingKey
  private val appContext = context.applicationContext
  private var lastGroupUsedAtMillis = 0L
  private val manager = appContext.getSystemService(WifiP2pManager::class.java)
    ?: error("Wi-Fi Direct is unsupported")
  private val channel = manager.initialize(appContext, appContext.mainLooper, null)
  @Volatile private var connectionWaiter: CompletableDeferred<WifiP2pInfo>? = null
  @Volatile private var peerWaiter: CompletableDeferred<WifiP2pDevice>? = null
  @Volatile private var expectedPeerAddress: String? = null
  private var activeNetworkId: Int? = null

  @Volatile private var currentSession: WifiDirectSession? = null
  private val mutableSession = MutableStateFlow<WifiDirectSession?>(null)
  override val session: StateFlow<WifiDirectSession?> = mutableSession.asStateFlow()
  private val receiver = object : BroadcastReceiver() {
    @SuppressLint("MissingPermission")
    override fun onReceive(context: Context, intent: Intent) {
      if (intent.action == WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION) {
        manager.requestConnectionInfo(channel) { info ->
          if (info.groupFormed) {
            if (info.groupOwnerAddress != null) {
              connectionWaiter?.complete(info)
            }
          } else {
            currentSession = null
            mutableSession.value = null
          }
        }
      } else if (intent.action == WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION) {
        requestExpectedPeer()
      }
    }
  }

  init {
    val filter = IntentFilter().apply {
      addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
      addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
      addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
    }
    if (Build.VERSION.SDK_INT >= 33) {
      appContext.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
    } else {
      @Suppress("DEPRECATION")
      appContext.registerReceiver(receiver, filter)
    }
  }

  override suspend fun ensureHostedGroup(): WifiDirectSession = ensureHostedGroup(30_000L, true)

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
    ) { group, endpoint ->
      currentSession = WifiDirectSession(
        endpoint.address.hostAddress.orEmpty(), group.deviceAddress, endpoint.deviceName, true,
        endpoint.address.hostAddress,
      )
    }
  }

  @SuppressLint("MissingPermission")
  internal fun upgradeGoService(): GoService = object : GoService {
    override suspend fun group() = requestGroupInfo()?.let {
      GoGroup(it.isGroupOwner, it.networkName, it.passphrase, it.`interface`,
        it.owner?.deviceAddress, it.owner?.deviceName)
    }

    override suspend fun create(name: String, passphrase: String) {
      val config = WifiP2pConfig.Builder().setNetworkName(name).setPassphrase(passphrase)
        .setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_AUTO).enablePersistentMode(false).build()
      try {
        action { manager.createGroup(channel, config, it) }
      } catch (failure: WifiP2pOperationException) {
        if (failure.reason == WifiP2pManager.BUSY) {
          androidWirelessError(TransportErrorCode.ERROR_BUSY, "Wi-Fi Direct in use")
        }
        throw GoConfigRejected()
      }
    }

    override suspend fun endpoint(group: GoGroup): GoEndpoint {
      val info = requestConnectionInfo()
      val address = info.groupOwnerAddress
      val networkInterface = group.interfaceName?.let(NetworkInterface::getByName)
      if (!info.groupFormed || !info.isGroupOwner || address == null || networkInterface == null ||
        networkInterface.inetAddresses.toList().none { it == address }
      ) androidWirelessError(TransportErrorCode.ERROR_INVALID_ENDPOINT, "Wi-Fi Direct owner interface unavailable")
      val name = group.deviceName?.takeIf(String::isNotBlank) ?: requestDeviceInfo()?.deviceName
      return GoEndpoint(address, networkInterface.index, name)
    }

    override suspend fun remove() = action { manager.removeGroup(channel, it) }

    override fun close() = this@WifiDirectController.close()
  }

  @SuppressLint("MissingPermission")
  suspend fun ensureHostedGroup(
    timeoutMillis: Long = 30_000L,
    preferTemporaryConfig: Boolean = true,
  ): WifiDirectSession {
    currentSession?.takeIf(WifiDirectSession::isGroupOwner)?.let {
      lastGroupUsedAtMillis = System.currentTimeMillis()
      return it
    }
    val existingGroup = requestGroupInfo()
    if (existingGroup != null && groupPolicy.shouldReuse(true, lastGroupUsedAtMillis)) {
      val existingInfo = requestConnectionInfo()
      if (existingInfo.groupFormed && existingInfo.groupOwnerAddress != null) {
        val localDevice = requestDeviceInfo()
        return sessionFrom(existingInfo, existingGroup, localDevice).also {
          currentSession = it
          mutableSession.value = it
          lastGroupUsedAtMillis = System.currentTimeMillis()
        }
      }
    }
    prepareForOperation()
    connectionWaiter = CompletableDeferred()
    val configured = if (
      preferTemporaryConfig && !Build.MODEL.equals("N10Pro", ignoreCase = true)
    ) {
      runCatching {
        action { listener -> manager.createGroup(channel, ephemeralGroupConfig(), listener) }
      }.onFailure { Log.w(TAG, "Configured temporary group unsupported; using system group", it) }.isSuccess
    } else {
      false
    }
    if (!configured) {
      actionWithBusyRetry { listener -> manager.createGroup(channel, listener) }
    }
    val info = awaitConnectionInfo(timeoutMillis)
    val group = requestGroupInfo()
    val localDevice = requestDeviceInfo()
    Log.i(TAG, "Created group ${group?.networkName}; owner=${group?.owner?.deviceAddress} ip=${info.groupOwnerAddress}")
    return sessionFrom(info, group, localDevice).also {
      currentSession = it
      mutableSession.value = it
      lastGroupUsedAtMillis = System.currentTimeMillis()
    }
  }

  private fun sessionFrom(
    info: WifiP2pInfo,
    group: WifiP2pGroup?,
    localDevice: WifiP2pDevice?,
  ): WifiDirectSession {
    activeNetworkId = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      group?.networkId?.takeIf { it >= 0 }
    } else {
      null
    }
    val ownerAddress = group?.owner?.deviceAddress
      ?.takeUnless(::isRedactedAddress)
      ?: localDevice?.deviceAddress
      ?: group?.owner?.deviceAddress
    val ownerName = group?.owner?.deviceName?.takeIf(String::isNotBlank)
      ?: localDevice?.deviceName?.takeIf(String::isNotBlank)
    return WifiDirectSession(
      requireNotNull(info.groupOwnerAddress).hostAddress ?: "192.168.49.1",
      ownerAddress,
      ownerName,
      true,
      info.groupOwnerAddress?.hostAddress,
      group?.networkName,
      group?.passphrase,
    )
  }

  @SuppressLint("MissingPermission")
  suspend fun joinHostedGroup(
    ownerDeviceAddress: String,
    ownerDeviceName: String,
    networkName: String? = null,
    passphrase: String? = null,
    timeoutMillis: Long = 30_000L,
  ): WifiDirectSession {
    currentSession?.takeIf {
      !it.isGroupOwner &&
        (ownerDeviceAddress.isBlank() || it.ownerDeviceName == ownerDeviceName)
    }?.let { return it }
    val canJoinWithCredentials = !networkName.isNullOrBlank() && !passphrase.isNullOrBlank()
    // With credentials derived from the pairing key the join needs no peer discovery, no WPS
    // approval and no teardown of a group that does not exist.
    if (requestGroupInfo() != null || !canJoinWithCredentials) prepareForOperation()
    val owner = if (!canJoinWithCredentials && (ownerDeviceAddress.isNotBlank() || ownerDeviceName.isNotBlank())) {
      discoverPeer(ownerDeviceAddress, ownerDeviceName, (timeoutMillis / 2).coerceAtLeast(5_000L))
    } else {
      null
    }
    connectionWaiter = CompletableDeferred()
    val config = WifiP2pConfig.Builder().apply {
      if (canJoinWithCredentials) {
        setNetworkName(requireNotNull(networkName))
        setPassphrase(requireNotNull(passphrase))
      }
      if (owner != null && !isRedactedAddress(owner.deviceAddress)) {
        setDeviceAddress(android.net.MacAddress.fromString(owner.deviceAddress))
      }
      setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_AUTO)
      enablePersistentMode(false)
    }.build()
    if (canJoinWithCredentials) {
      Log.i(TAG, "Joining authenticated group $networkName without WPS approval")
    } else {
      Log.i(TAG, "Connecting to discovered owner ${requireNotNull(owner).deviceAddress} (${owner.deviceName})")
    }
    actionWithBusyRetry { listener -> manager.connect(channel, config, listener) }
    val info = awaitConnectionInfo(timeoutMillis)
    val group = requestGroupInfo()
    Log.i(TAG, "Joined group owner=${info.groupOwnerAddress}")
    return WifiDirectSession(
      requireNotNull(info.groupOwnerAddress).hostAddress ?: "192.168.49.1",
      requestDeviceInfo()?.deviceAddress,
      owner?.deviceName ?: ownerDeviceName,
      info.isGroupOwner,
      localIpv4Address(group?.`interface`),
      group?.networkName,
      null,
    ).also {
      currentSession = it;
      mutableSession.value = it
    }
  }

  @SuppressLint("MissingPermission")
  private suspend fun discoverPeer(
    ownerDeviceAddress: String,
    ownerDeviceName: String,
    timeoutMillis: Long,
  ): WifiP2pDevice {
    expectedPeerAddress = ownerDeviceAddress
    peerWaiter = CompletableDeferred()
    var discovered = false
    try {
      actionWithBusyRetry { listener -> manager.discoverPeers(channel, listener) }
      return withTimeout(timeoutMillis) {
        while (true) {
          requestExpectedPeer()
          val peers = requestPeers()
          val peer = peers.firstOrNull {
            it.deviceAddress.equals(ownerDeviceAddress, ignoreCase = true) ||
              (ownerDeviceName.isNotBlank() && it.deviceName == ownerDeviceName)
          } ?: peers.firstOrNull { it.isGroupOwner }
          if (peer != null) {
            discovered = true
            Log.i(TAG, "Discovered expected owner ${peer.deviceAddress}")
            return@withTimeout peer
          }
          delay(250L)
        }
        error("unreachable")
      }
    } finally {
      // connect() stops discovery itself. Some vendor implementations flush the
      // peer table in stopPeerDiscovery(), making the just-discovered config invalid.
      if (!discovered) {
        runCatching { action { listener -> manager.stopPeerDiscovery(channel, listener) } }
      }
      expectedPeerAddress = null
      peerWaiter = null
    }
  }

  @SuppressLint("MissingPermission")
  private fun requestExpectedPeer() {
    val expected = expectedPeerAddress ?: return
    val waiter = peerWaiter ?: return
    manager.requestPeers(channel) { peers ->
      peers.deviceList.firstOrNull { it.deviceAddress.equals(expected, ignoreCase = true) }
        ?.let {
          Log.i(TAG, "Discovered expected owner ${it.deviceAddress}")
          waiter.complete(it)
        }
    }
  }

  @SuppressLint("MissingPermission")
  private suspend fun requestPeers(): Collection<WifiP2pDevice> = suspendCancellableCoroutine { continuation ->
    manager.requestPeers(channel) { peers -> continuation.resume(peers.deviceList) }
  }

  @SuppressLint("MissingPermission")
  private suspend fun awaitConnectionInfo(timeoutMillis: Long): WifiP2pInfo = withTimeout(timeoutMillis) {
    var waiter = connectionWaiter ?: CompletableDeferred<WifiP2pInfo>().also { connectionWaiter = it }
    val current = requestConnectionInfo()
    if (current.groupFormed && current.groupOwnerAddress != null) return@withTimeout current
    // WIFI_P2P_CONNECTION_CHANGED completes the waiter; the slow re-check only covers vendor
    // stacks that drop the broadcast.
    while (true) {
      val info = withTimeoutOrNull(BROADCAST_RECHECK_MILLIS) { waiter.await() } ?: requestConnectionInfo()
      if (info.groupFormed && info.groupOwnerAddress != null) return@withTimeout info
      if (waiter.isCompleted) {
        waiter = CompletableDeferred<WifiP2pInfo>().also { connectionWaiter = it }
        delay(BROADCAST_RECHECK_MILLIS)
      }
    }
    error("unreachable")
  }

  @SuppressLint("MissingPermission")
  private suspend fun requestConnectionInfo(): WifiP2pInfo = suspendCancellableCoroutine { continuation ->
    manager.requestConnectionInfo(channel) { info -> continuation.resume(info) }
  }

  @SuppressLint("MissingPermission")
  suspend fun closeHostedGroup() {
    runCatching { action { listener -> manager.removeGroup(channel, listener) } }
    lastGroupUsedAtMillis = 0L
    clearSession()
  }

  suspend fun disconnectJoinedGroup() = closeHostedGroup()

  /** Dispatches group removal without waiting for vendor callbacks on an Android main thread. */
  @SuppressLint("MissingPermission")
  override fun requestCloseGroup() {
    runCatching {
      manager.removeGroup(
        channel,
        object : WifiP2pManager.ActionListener {
          override fun onSuccess() {
            Log.i(TAG, "Wi-Fi Direct group removal completed")
          }
          override fun onFailure(reason: Int) {
            Log.w(TAG, "Wi-Fi Direct group removal failed: $reason")
          }
        }
      )
    }.onFailure { Log.w(TAG, "Unable to request Wi-Fi Direct group removal", it) }
    lastGroupUsedAtMillis = 0L
    clearSession()
  }

  private fun clearSession() {
    activeNetworkId = null
    currentSession = null
    mutableSession.value = null
  }

  @SuppressLint("MissingPermission")
  private suspend fun prepareForOperation() {
    runCatching { action { listener -> manager.stopPeerDiscovery(channel, listener) } }
    runCatching { action { listener -> manager.cancelConnect(channel, listener) } }
    runCatching { action { listener -> manager.removeGroup(channel, listener) } }
    delay(groupPolicy.teardownDelay())
  }

  @SuppressLint("MissingPermission")
  private suspend fun requestDeviceInfo(): WifiP2pDevice? = suspendCancellableCoroutine { continuation ->
    manager.requestDeviceInfo(channel) { device -> continuation.resume(device) }
  }

  private fun isRedactedAddress(address: String): Boolean = address.equals("02:00:00:00:00:00", ignoreCase = true)

  @SuppressLint("MissingPermission")
  private suspend fun requestGroupInfo(): WifiP2pGroup? = suspendCancellableCoroutine { continuation ->
    manager.requestGroupInfo(channel) { group -> continuation.resume(group) }
  }

  private fun localIpv4Address(interfaceName: String?): String? = interfaceName?.let { name ->
    runCatching {
      java.net.NetworkInterface.getByName(name)?.inetAddresses?.toList()
        ?.firstOrNull { !it.isLoopbackAddress && it is java.net.Inet4Address }
        ?.hostAddress
    }.getOrNull()
  }

  private fun ephemeralGroupConfig(): WifiP2pConfig {
    val random = ByteArray(8).also(SecureRandom()::nextBytes)
      .joinToString("") { "%02x".format(it) }
    val credentials = pairingKey?.let(groupPolicy::credentials)
    val builder = WifiP2pConfig.Builder()
      .setNetworkName(credentials?.ssid ?: "DIRECT-BH-BetterHv-${random.take(6)}")
      .setPassphrase(credentials?.passphrase ?: "BetterHv-$random")
      .enablePersistentMode(credentials != null)
    builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_5GHZ)
    return builder.build()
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

  private suspend fun actionWithBusyRetry(call: (WifiP2pManager.ActionListener) -> Unit) {
    repeat(4) { attempt ->
      try {
        action(call)
        return
      } catch (failure: WifiP2pOperationException) {
        val transient = failure.reason == WifiP2pManager.BUSY || failure.reason == WifiP2pManager.ERROR
        if (!transient || attempt == 3) throw failure
        Log.w(TAG, "Transient Wi-Fi Direct failure ${failure.reason}; retry ${attempt + 1}/3")
        delay(groupPolicy.reconnectDelay(attempt))
      }
    }
  }

  override fun close() {
    connectionWaiter?.cancel()
    peerWaiter?.cancel()
    runCatching { appContext.unregisterReceiver(receiver) }
    runCatching { channel.close() }
  }

  private class WifiP2pOperationException(val reason: Int) :
    IllegalStateException(
      when (reason) {
        WifiP2pManager.P2P_UNSUPPORTED -> "System reports that Wi-Fi Direct is unsupported"
        WifiP2pManager.BUSY -> "Wi-Fi Direct is busy or disabled; enable WLAN and try again"
        WifiP2pManager.ERROR -> "Wi-Fi Direct firmware temporarily rejected the operation"
        else -> "Wi-Fi Direct operation failed: $reason"
      },
    )

  private companion object {
    const val BROADCAST_RECHECK_MILLIS = 1_000L
    const val TAG = "BetterHvWifi"
  }
}
