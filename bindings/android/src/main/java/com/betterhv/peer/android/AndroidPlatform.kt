package com.betterhv.peer.android

import android.content.Context
import android.os.SystemClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.util.concurrent.ConcurrentHashMap

/** Identifies one permission/consent prompt and the requested local radio role. */
data class WirelessApproval(val requestId: Long, val generation: Long, val role: AndroidWifiRole)

enum class AndroidWifiRole { GROUP_OWNER, STATION }
enum class AndroidBleRole { CENTRAL, PERIPHERAL }

internal class AndroidPlatform(
  context: Context,
  private val consent: suspend (WirelessApproval) -> Boolean,
  private val protection: AndroidIdentityProtection,
) : AutoCloseable {
  private data class Request(val id: Long, val generation: Long)

  private val context = context.applicationContext
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val backend = SystemAndroidWireless(this.context)
  private val scan = ScanGate(BleReceiverScanner(this.context))
  private val approvals = ConcurrentHashMap<Request, Job>()
  private val jobs = ConcurrentHashMap<Request, Job>()
  private val leases = ConcurrentHashMap<Request, WirelessBinding>()
  private val admission = AndroidWirelessAdmission(backend)
  private val bleLock = Any()
  private val bleClients = ConcurrentHashMap<String, BleProtocolClient>()
  private var scanJob: Job? = null
  private var peripheral: BleSenderPeripheral? = null

  fun wirelessPermitted() = backend.hasPermission()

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
        val attempt = WirelessAttempt({ (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0) }) {
          check(NativeBridge.authorizeWireless(handle, id, generation)) { "Wireless attempt expired or was cancelled" }
        }
        lease = admission.prepare(attempt, AndroidWifiRole.entries[role], remote, ssid, passphrase)
        check(!lease.isLost)
        leases[request] = lease
        val credential = lease.passphrase
        try {
          published = NativeBridge.wirelessReady(handle, id, generation, lease.localAddress.address,
            lease.interfaceIndex, lease.networkHandle, lease.ssid, credential)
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

  fun bleStart(handle: Long, generation: Long, role: Int) = synchronized(bleLock) {
    check(scanJob == null && peripheral == null) { "BLE is already active" }
    if (role == AndroidBleRole.CENTRAL.ordinal) {
      scanJob = scope.launch {
        try {
          val seen = mutableSetOf<String>()
          while (isActive) scan.discover(20_000L) { peers ->
            for (peer in peers) {
              if (seen.add(peer.address)) NativeBridge.bleEvent(handle, generation, BLE_FOUND, peer.address, null, 0)
            }
          }
        } catch (failure: Exception) {
          if (failure is CancellationException) throw failure
        } finally {
          NativeBridge.bleEvent(handle, generation, BLE_STOPPED, "", null, 0)
        }
      }
    } else {
      val service = BleSenderPeripheral(context, { byteArrayOf() }, listener = object : ControlPeripheralListener {
        override fun onSubscribed(peerKey: String) {
          NativeBridge.bleEvent(handle, generation, BLE_CONNECTED, peerKey, null, 0)
        }

        override fun onRecord(peerKey: String, record: ByteArray) {
          NativeBridge.bleEvent(handle, generation, BLE_DATA, peerKey, record, 0)
        }

        override fun onMtu(peerKey: String, mtu: Int) {
          NativeBridge.bleEvent(handle, generation, BLE_MTU, peerKey, null, mtu)
        }

        override fun onDisconnected(peerKey: String) {
          NativeBridge.bleEvent(handle, generation, BLE_DISCONNECTED, peerKey, null, 0)
        }
      })
      try {
        service.start()
        peripheral = service
      } catch (failure: Throwable) {
        service.close()
        throw failure
      }
    }
  }

  fun bleStop() = synchronized(bleLock) {
    scanJob?.cancel()
    scanJob = null
    peripheral?.close()
    peripheral = null
    bleClients.values.forEach(BleProtocolClient::close)
    bleClients.clear()
  }

  fun bleConnect(handle: Long, generation: Long, peer: String) {
    val scan = synchronized(bleLock) { checkNotNull(scanJob) }
    val client = runBlocking { BleProtocolClient.connect(context, peer) }
    synchronized(bleLock) {
      if (scanJob !== scan || bleClients.putIfAbsent(peer, client) != null) {
        client.close()
        error("BLE connection request is stale or already active")
      }
      NativeBridge.bleEvent(handle, generation, BLE_CONNECTED, peer, null, 0)
      NativeBridge.bleEvent(handle, generation, BLE_MTU, peer, null, client.mtu)
    }
    scope.launch {
      try {
        while (isActive) {
          val packet = client.receive() ?: break
          NativeBridge.bleEvent(handle, generation, BLE_DATA, peer, packet, 0)
        }
      } finally {
        bleClients.remove(peer, client)
        client.close()
        NativeBridge.bleEvent(handle, generation, BLE_DISCONNECTED, peer, null, 0)
      }
    }
  }

  fun bleWrite(peer: String, data: ByteArray) {
    val server = synchronized(bleLock) { peripheral }
    runBlocking {
      if (server != null) server.notify(peer, data)
      else checkNotNull(bleClients[peer]) { "Unknown BLE peer" }.send(data)
    }
  }

  fun protect(data: ByteArray): ByteArray = protection.protect(data)
  fun unprotect(data: ByteArray): ByteArray = protection.unprotect(data)

  override fun close() {
    scope.cancel()
    bleStop()
    leases.values.forEach(WirelessBinding::close)
    leases.clear()
  }

  private companion object {
    const val BLE_FOUND = 0
    const val BLE_CONNECTED = 1
    const val BLE_DATA = 2
    const val BLE_MTU = 3
    const val BLE_DISCONNECTED = 4
    const val BLE_STOPPED = 5
  }
}
