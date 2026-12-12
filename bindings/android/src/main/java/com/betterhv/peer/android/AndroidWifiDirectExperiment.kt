package com.betterhv.peer.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.SupplicantState
import android.net.wifi.WifiManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

/** A V5 echo host scoped to a new Android Wi-Fi Direct owner interface. */
class AndroidWifiDirectExperiment private constructor(
  private val sdk: AndroidPeerSdk,
  private val lease: AndroidLeaseDetails,
  private val station: () -> WifiAssociation,
  private val originalStation: WifiAssociation,
  private val scope: CoroutineScope,
  group: WifiDirectController.HostedGroup,
  peerId: String,
  private val discovery: Boolean,
) {
  data class Status(
    val deviceName: String,
    val peerId: String,
    val tcpEndpoint: String? = null,
    val quicEndpoint: String? = null,
    val discoveryEndpoint: String? = null,
    val invitation: String? = null,
    val authenticatedConnections: Int = 0,
    val completedEchoes: Int = 0,
    val lastEchoCarrier: AndroidPipe.Carrier? = null,
    val frequencyMhz: Int = 0,
    val staPreserved: Boolean = true,
    val error: String? = null,
  )

  private val current = MutableStateFlow(Status(group.deviceName, peerId, frequencyMhz = group.frequencyMhz))
  val status = current.asStateFlow()
  private val lock = Mutex()
  private val sessions = Semaphore(4)
  private val peers = ConcurrentHashMap.newKeySet<AndroidPeer>()
  private var listener: AndroidPeerHost? = null
  private var work: Job? = null

  /** Supplies the active group credentials to a local, operator-requested handoff. */
  suspend fun withGroupCredentials(display: (String, ByteArray) -> Unit) = lock.withLock {
    checkNotNull(listener) { "V5 listener is stopped" }
    verifyStation()
    val details = sdk.leaseDetails()
    val password = checkNotNull(details.passphrase)
    try { display(checkNotNull(details.ssid).decodeToString(), password) } finally { password.fill(0) }
  }

  /** Replace the V5 listener and its sessions, retaining the group, identity, and pins. */
  suspend fun restartListener(): Status = lock.withLock {
    stopListener()
    verifyStation()
    val host = sdk.host(lease.endpoint(0), enableQuic = true)
    try {
      val quic = checkNotNull(host.quicAddress) { "V5 QUIC listener is unavailable" }
      val udp = if (discovery) enableDiscovery(host) else null
      val invitation = host.openInvitation()
      verifyStation()
      current.update { it.copy(tcpEndpoint = host.address, quicEndpoint = quic, discoveryEndpoint = udp,
        invitation = invitation, error = null) }
      listener = host
      work = scope.launch { serve(host) }
      current.value
    } catch (failure: Throwable) {
      host.close()
      throw failure
    }
  }

  /** Issue a fresh, single-attempt V5 invitation. A pinned peer reconnects without a code. */
  suspend fun refreshInvitation(): Status = lock.withLock {
    val code = checkNotNull(listener) { "V5 listener is stopped" }.openInvitation()
    current.update { it.copy(invitation = code) }
    current.value
  }

  private suspend fun stopListener() {
    val host = listener
    listener = null
    work?.cancel()
    host?.close()
    peers.forEach(AndroidPeer::close)
    try {
      work?.cancelAndJoin()
    } finally {
      work = null
      current.update { it.copy(tcpEndpoint = null, quicEndpoint = null, discoveryEndpoint = null, invitation = null) }
    }
  }

  private suspend fun enableDiscovery(host: AndroidPeerHost): String {
    val endpoint = lease.endpoint(DISCOVERY_PORT)
    repeat(10) {
      try {
        return host.enableDiscovery(endpoint)
      } catch (failure: IOException) {
        if (!failure.message.orEmpty().contains("Address already in use", ignoreCase = true)) throw failure
        // Dropping the previous Rust host aborts its UDP task on the runtime executor.
        delay(100L)
      }
    }
    return host.enableDiscovery(endpoint)
  }

  private fun verifyStation() {
    val preserved = runCatching(station).getOrNull() == originalStation
    current.update { it.copy(staPreserved = preserved) }
    if (!preserved) {
      sdk.close()
      error("The original Wi-Fi association or default network changed")
    }
  }

  private suspend fun serve(host: AndroidPeerHost) = coroutineScope {
    try {
      while (isActive) {
        verifyStation()
        val peer = host.accept(500L) ?: continue
        if (!sessions.tryAcquire()) {
          peer.close()
          continue
        }
        peers.add(peer)
        current.update { it.copy(authenticatedConnections = it.authenticatedConnections + 1) }
        val job = launch { peer.use { servePeer(it) } }
        job.invokeOnCompletion {
          peer.close()
          peers.remove(peer)
          sessions.release()
        }
      }
    } catch (cancelled: CancellationException) {
      throw cancelled
    } catch (failure: Exception) {
      if (isActive) {
        current.update { it.copy(tcpEndpoint = null, quicEndpoint = null, discoveryEndpoint = null, invitation = null,
          error = failure.message ?: "Wi-Fi Direct listener stopped") }
      }
    } finally {
      host.close()
      peers.forEach(AndroidPeer::close)
    }
  }

  private suspend fun servePeer(peer: AndroidPeer) {
    try {
      while (true) {
        val event = peer.nextEvent(500L) ?: continue
        event.use {
          when (event) {
            is AndroidPeerEvent.PipeRequest -> if (event.name == ECHO_PIPE) echo(event)
            is AndroidPeerEvent.Disconnected -> return
            else -> Unit
          }
        }
      }
    } catch (_: IOException) {
      // A disconnected or timed-out peer releases its session slot.
    } catch (closed: IllegalStateException) {
      if (closed.message != "V5 resource is closed") throw closed
    }
  }

  private suspend fun echo(request: AndroidPeerEvent.PipeRequest) = withTimeout(10_000L) {
    request.accept().use { pipe ->
      val carrier = pipe.carrier
      val buffer = ByteArray(128 * 1024)
      var total = 0
      while (true) {
        val count = pipe.readInto(buffer, timeoutMillis = ECHO_IO_TIMEOUT_MILLIS)
        if (count == 0) break
        total += count
        if (total > ECHO_LIMIT) return@withTimeout
        pipe.write(buffer, 0, count, timeoutMillis = ECHO_IO_TIMEOUT_MILLIS)
      }
      pipe.finish(timeoutMillis = ECHO_IO_TIMEOUT_MILLIS)
      current.update { it.copy(completedEchoes = it.completedEchoes + 1, lastEchoCarrier = carrier) }
    }
  }

  companion object {
    const val DISCOVERY_PORT = 44195
    const val ECHO_PIPE = "echo"
    private const val ECHO_LIMIT = 256 * 1024
    private const val ECHO_IO_TIMEOUT_MILLIS = 3_000L

    /**
     * Start the host after permission is granted and Wi-Fi is associated. Invoke [block]
     * once the host is reachable. Returning or cancelling stops the host and releases
     * the group. Use a stable private [directory] to retain pairing pins between runs.
     */
    suspend fun <T> run(
      context: Context,
      directory: File = File(context.noBackupFilesDir, "peer-v5-wifi-direct-demo"),
      discovery: Boolean = true,
      consent: suspend (WirelessApproval) -> Boolean,
      block: suspend AndroidWifiDirectExperiment.() -> T,
    ): T = coroutineScope {
      val app = context.applicationContext
      val station = { currentWifi(app) }
      val before = station()
      AndroidPeerSdk.open(app, directory, verifiedWifiRoles = setOf(AndroidWifiRole.GROUP_OWNER),
        consent = consent).use { sdk ->
        val scoped = sdk.prepareWireless(AndroidWifiRole.GROUP_OWNER)
        var groupName: String? = null
        var completed = false
        try {
          val lease = scoped.leaseDetails()
          lease.passphrase?.fill(0)
          val ssid = checkNotNull(lease.ssid).decodeToString()
          groupName = ssid
          val group = WifiDirectController(app).use { it.hostedGroup(lease, ssid) }
          val identity = scoped.peerId().joinToString("") { "%02x".format(it) }
          val experiment = AndroidWifiDirectExperiment(scoped, lease, station, before, this, group, identity, discovery)
          try {
            experiment.restartListener()
            experiment.block().also { completed = true }
          } finally {
            withContext(NonCancellable) { experiment.stopListener() }
          }
        } finally {
          scoped.close()
          val ssid = groupName
          if (ssid != null && completed) {
            WifiDirectController(app).use { it.awaitGroupRemoval(ssid) }
            check(station() == before) { "The original Wi-Fi association or default network changed" }
          }
        }
      }
    }

    @Suppress("DEPRECATION")
    private fun currentWifi(context: Context): WifiAssociation {
      val wifi = checkNotNull(context.getSystemService(WifiManager::class.java)).connectionInfo
      val bssid = wifi.bssid
      check(wifi.supplicantState == SupplicantState.COMPLETED && wifi.networkId >= 0 &&
        bssid != null && bssid != "02:00:00:00:00:00" && bssid != "00:00:00:00:00:00") {
        "Connect Android to Wi-Fi and grant location access before starting the experiment"
      }
      val connectivity = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
      val network = connectivity.activeNetwork
      check(network != null && connectivity.getNetworkCapabilities(network)
        ?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
        "Android needs Wi-Fi as its default network before starting the experiment"
      }
      return WifiAssociation(wifi.networkId, bssid, wifi.frequency, network)
    }
  }

  private data class WifiAssociation(val networkId: Int, val bssid: String, val frequencyMhz: Int, val defaultNetwork: Network)
}
