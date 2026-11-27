package com.betterhv.transport.android

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import com.betterhv.transport.core.discovery.PairedPeer
import com.betterhv.transport.core.discovery.PeerAddressBook
import com.betterhv.transport.core.discovery.PeerProtocol
import com.betterhv.transport.core.lan.LanDiscovery
import com.betterhv.transport.core.lan.TcpAttach
import com.betterhv.transport.core.lan.TcpRecordLink
import com.betterhv.transport.core.session.ConnectedPeer
import com.betterhv.transport.core.session.PairingKey
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.session.RecordLink
import com.betterhv.transport.core.session.TransportClient
import com.betterhv.transport.core.wire.P2pGroupInfo
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.TransportEndpoint
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

class PeerConnectionManager<F : Any>(
  context: Context,
  parentScope: CoroutineScope,
  private val client: TransportClient<F>,
  private val codec: WireCodec<F>,
  private val pairings: AndroidPairingStore,
  private val addressBook: PeerAddressBook,
  private val matchesAdvertisement: (DiscoveredBlePeer, PairedPeer) -> Boolean,
  private val capabilities: () -> TransportCapabilities = { TransportCapabilities() },
  private val profile: BleProfileConfig = BleProfileConfig(),
  private val wifiDirect: WifiDirectController? = null,
  private val requestP2p: suspend (ConnectedPeer<F>) -> P2pGroupInfo? = {
    it.handshake.serverHello.capabilities.p2p
  },
  lanPreferencesName: String = "peer_transport_lan",
  private val log: (String) -> Unit = {},
) : AutoCloseable {
  private val app = context.applicationContext
  private val scope = CoroutineScope(parentScope.coroutineContext + SupervisorJob(parentScope.coroutineContext[Job]))
  private val scanGate = ScanGate(BleReceiverScanner(app, profile))
  private val remembered = app.getSharedPreferences(lanPreferencesName, Context.MODE_PRIVATE)
  private val jobs = HashMap<String, Job>()
  private val sessions = ConcurrentHashMap<String, ConnectedPeer<F>>()
  private val mutableConnected = MutableStateFlow<Map<String, List<String>>>(emptyMap())
  val connected: StateFlow<Map<String, List<String>>> = mutableConnected.asStateFlow()
  private val p2pMutex = Mutex()
  private var registered = false
  private val screenOn = object : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
      sessions.values.forEach { peer ->
        scope.launch {
          if (peer.connection.idleMillis() >= STALE_MILLIS && !peer.connection.probe(PROBE_MILLIS)) peer.close()
        }
      }
    }
  }

  @Synchronized
  fun start() {
    if (!registered) {
      ContextCompat.registerReceiver(
        app, screenOn, IntentFilter(Intent.ACTION_SCREEN_ON), ContextCompat.RECEIVER_NOT_EXPORTED,
      )
      registered = true
    }
    val paired = pairings.pairedClients.filterNot { it.legacy }.associateBy { it.id }
    (jobs.keys - paired.keys).forEach(::forget)
    paired.values.forEach { peer ->
      if (jobs[peer.id]?.isActive != true) jobs[peer.id] = scope.launch { maintain(peer) }
    }
  }

  fun session(peerId: String): ConnectedPeer<F>? = sessions[peerId]?.takeIf { it.connection.isOpen }

  @Synchronized
  fun forget(peerId: String) {
    jobs.remove(peerId)?.cancel()
    sessions.remove(peerId)?.close()
    addressBook.forget(peerId)
    remembered.edit { remove(peerId) }
    publish()
  }

  @Synchronized
  fun stop() {
    if (registered) app.unregisterReceiver(screenOn)
    registered = false
    jobs.values.forEach { it.cancel() }
    jobs.clear()
    sessions.values.forEach { it.close() }
    sessions.clear()
    publish()
  }

  override fun close() {
    stop()
    scope.cancel()
  }

  private suspend fun maintain(peer: PairedPeer) {
    var failures = 0
    while (scope.isActive) {
      try {
        val key = pairings.sharedKey(peer.id) ?: return
        val control = connectControl(peer)
        val connectedPeer = try {
          client.handshake(control, PairingKey(peer.id, key), capabilities())
        } catch (error: Throwable) {
          if (control is TcpRecordLink) remembered.edit { remove(peer.id) }
          if (control is BleProtocolClient) addressBook.recordFailure(peer.id)
          throw error
        }
        failures = 0
        connectedPeer.use {
          sessions[peer.id] = it
          try {
            when (control) {
              is TcpRecordLink -> remembered.edit {
                putString(peer.id, "${control.remoteAddress}:${control.remotePort}")
              }
              is BleProtocolClient -> addressBook.recordSuccess(peer.id, control.address, PeerProtocol.V4)
            }
            coroutineScope {
              val links = launch { it.connection.links.collect { publish() } }
              val attach = launch { keepLanAttached(it, key) }
              try {
                it.connection.awaitClosed()
              } finally {
                links.cancel()
                attach.cancel()
              }
            }
          } finally {
            sessions.remove(peer.id, it)
            publish()
          }
        }
      } catch (error: CancellationException) {
        throw error
      } catch (error: Exception) {
        log("Connection to ${peer.id} failed: ${error.message}")
      }
      delay(BACKOFF_MILLIS[failures])
      failures = (failures + 1).coerceAtMost(BACKOFF_MILLIS.lastIndex)
    }
  }

  private suspend fun connectControl(peer: PairedPeer): RecordLink = coroutineScope {
    val lanLink = AtomicReference<RecordLink?>()
    val bleLink = AtomicReference<RecordLink?>()
    val lan = async { attempt { connectLan(peer)?.also(lanLink::set) } }
    val ble = async {
      delay(BLE_DELAY_MILLIS)
      if (bluetoothOn()) attempt { connectBle(peer).also(bleLink::set) } else null
    }
    var winner: RecordLink? = null
    try {
      winner = select {
        lan.onAwait { it ?: ble.await() }
        ble.onAwait { it ?: lan.await() }
      }
      winner ?: error("Peer is unreachable over LAN and Bluetooth")
    } finally {
      lan.cancel()
      ble.cancel()
      kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
        lan.join()
        ble.join()
        lanLink.get()?.takeUnless { it === winner }?.close()
        bleLink.get()?.takeUnless { it === winner }?.close()
      }
    }
  }

  private suspend fun connectLan(peer: PairedPeer): TcpRecordLink? {
    val cached = remembered.getString(peer.id, null)
    val port = cached?.substringAfterLast(':')?.toIntOrNull()
    if (cached != null && port != null) {
      attempt {
        TcpAttach.dialControl(cached.substringBeforeLast(':'), port, connectTimeoutMillis = 800, config = client.config)
      }?.let { return it }
    }
    val hash = peer.identityHash ?: return null
    val found = LanDiscovery.find(1_500, codec = codec, config = client.config) {
      it.identityHashHex.equals(hash, ignoreCase = true)
    } ?: return null
    return TcpAttach.dialControl(found.host, found.tcpPort, config = client.config)
  }

  @SuppressLint("MissingPermission")
  private fun bluetoothOn(): Boolean = app.getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true

  private suspend fun connectBle(peer: PairedPeer): BleProtocolClient {
    addressBook.addressFor(peer.id)?.let { cached ->
      attempt {
        BleProtocolClient.connect(app, cached, profile = profile, attempts = 1, connectTimeoutMillis = 3_000)
      }?.let { return it }
      addressBook.recordFailure(peer.id)
    }
    val discovered = scanGate.find(8_000) { matchesAdvertisement(it, peer) } ?: error("Peer is not advertising")
    return BleProtocolClient.connect(app, discovered.address, profile = profile)
  }

  private fun candidates(peer: ConnectedPeer<F>): List<TransportEndpoint> {
    val remote = peer.handshake.serverHello.capabilities
    return (remote.lanCandidates + listOfNotNull(remote.lan)).distinct()
  }

  private suspend fun keepLanAttached(peer: ConnectedPeer<F>, psk: ByteArray) {
    var failures = 0
    while (peer.connection.isOpen) {
      if (!hasFastLink(peer)) {
        val attached = client.attachTcp(peer, psk, candidates(peer)).any { it.isSuccess }
        if (attached) {
          failures = 0
        } else if (failures < 3) {
          delay(500L * ++failures)
          continue
        }
      }
      if (hasFastLink(peer)) {
        peer.connection.links.first { !hasFastLink(peer) }
      }
      delay(if (failures == 0) 300 else 15_000)
    }
  }

  suspend fun awaitFastLink(peer: ConnectedPeer<F>, timeoutMillis: Long = 2_000): Boolean {
    if (hasFastLink(peer)) return true
    if (candidates(peer).isEmpty()) return false
    return withTimeoutOrNull(timeoutMillis) { peer.connection.links.first { hasFastLink(peer) } } != null
  }

  suspend fun ensureP2p(peer: ConnectedPeer<F>): Boolean = p2pMutex.withLock {
    if (awaitFastLink(peer)) return true
    val controller = wifiDirect ?: return false
    val key = pairings.sharedKey(peer.connection.peerDeviceId) ?: return false
    attempt {
      val group = requestP2p(peer) ?: return@attempt false
      controller.joinHostedGroup("", "", group.ssid, group.passphrase, timeoutMillis = 25_000)
      val address = InetAddress.getByAddress(group.groupOwnerIp).hostAddress ?: return@attempt false
      client.attachTcp(
        peer, key, listOf(TransportEndpoint(address, group.port)), PeerConnection.LABEL_P2P,
      ).any { it.isSuccess }
    } ?: false
  }

  private fun hasFastLink(peer: ConnectedPeer<F>): Boolean =
    peer.connection.hasLink(PeerConnection.LABEL_LAN) || peer.connection.hasLink(PeerConnection.LABEL_P2P)

  private inline fun <T> attempt(block: () -> T): T? = try {
    block()
  } catch (error: CancellationException) {
    throw error
  } catch (error: Exception) {
    log(error.message.orEmpty())
    null
  }

  private fun publish() {
    mutableConnected.value = sessions.mapValues { it.value.connection.links.value }
  }

  private companion object {
    val BACKOFF_MILLIS = longArrayOf(250, 1_000, 2_000, 5_000, 10_000)
    const val BLE_DELAY_MILLIS = 300L
    const val STALE_MILLIS = 12_000L
    const val PROBE_MILLIS = 1_500L
  }
}
