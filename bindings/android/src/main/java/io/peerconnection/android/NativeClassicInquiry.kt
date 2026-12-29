package io.peerconnection.android

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothClass
import android.bluetooth.BluetoothDevice
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import android.os.SystemClock
import java.io.IOException
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue

/** One caller-requested inquiry. SDP can also query previously bonded Classic devices. */
@SuppressLint("MissingPermission")
internal class NativeClassicInquiry(
  private val context: Context,
  private val adapter: BluetoothAdapter,
  private val service: UUID,
) : AutoCloseable {
  private val queue = ArrayBlockingQueue<NativeClassicDevice>(MAX_DEVICES)
  private val requests = ClassicSdpQueue<BluetoothDevice>(MAX_DEVICES)
  private var closed = false
  private var ownsInquiry = false
  private var inquiryNotBefore = 0L
  private var inquiryFinishedAt: Long? = null
  private var registered = false
  private var failure: Exception? = null
  private var nextPermissionCheck = 0L

  private val receiver = object : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
      try {
        receive(intent)
      } catch (_: SecurityException) {
        stopWithFailure(SecurityException("Classic Bluetooth inquiry permission denied"))
      }
    }
  }

  init {
    val filter = IntentFilter().apply {
      addAction(BluetoothDevice.ACTION_FOUND)
      addAction(BluetoothDevice.ACTION_UUID)
      addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED)
      addAction(BluetoothAdapter.ACTION_STATE_CHANGED)
    }
    synchronized(this) {
      try {
        if (!adapter.isEnabled) throw ClassicAdapterUnavailable()
        if (adapter.isDiscovering) throw IOException("Classic Bluetooth inquiry is already running")
        if (Build.VERSION.SDK_INT >= 33) {
          context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        } else {
          context.registerReceiver(receiver, filter)
        }
        registered = true
        // Android queues service discovery behind an active Inquiry. Try known peers
        // first, using cached UUIDs only for ordering. Still require an SDP result.
        adapter.bondedDevices.orEmpty().sortedBy { device ->
          when {
            device.uuids?.any { it.uuid == service } == true -> 0
            device.bluetoothClass?.majorDeviceClass == BluetoothClass.Device.Major.COMPUTER -> 1
            device.bluetoothClass?.majorDeviceClass == BluetoothClass.Device.Major.PHONE -> 2
            else -> 3
          }
        }.forEach { device ->
          enqueue(device)
        }
        val now = SystemClock.elapsedRealtime()
        requests.dispatch(now, ::queryService)
        if (requests.idle) startInquiry(now) else inquiryNotBefore = now + SDP_HEAD_START_MS
      } catch (failure: Exception) {
        close()
        throw failure
      }
    }
  }

  private fun startInquiry(now: Long) {
    // Another application may have started a scan during the SDP window.
    ownsInquiry = !adapter.isDiscovering && adapter.startDiscovery()
    if (!ownsInquiry) {
      inquiryFinishedAt = now
      if (requests.idle) throw IOException("Android could not start Classic Bluetooth inquiry")
    }
  }

  @Synchronized
  private fun receive(intent: Intent) {
    if (closed) return
    if (intent.action == BluetoothAdapter.ACTION_DISCOVERY_FINISHED) {
      if (!ownsInquiry) return
      ownsInquiry = false
      inquiryFinishedAt = SystemClock.elapsedRealtime()
      return
    }
    if (intent.action == BluetoothAdapter.ACTION_STATE_CHANGED) {
      if (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR) != BluetoothAdapter.STATE_ON) {
        stopWithFailure(ClassicAdapterUnavailable())
      }
      return
    }
    @Suppress("DEPRECATION")
    val device = intent.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE) ?: return
    when (intent.action) {
      BluetoothDevice.ACTION_FOUND -> {
        if (ownsInquiry) enqueue(device, nearby = true)
      }
      BluetoothDevice.ACTION_UUID -> {
        @Suppress("DEPRECATION")
        val services = intent.getParcelableArrayExtra(BluetoothDevice.EXTRA_UUID)
        val found = services?.any { (it as? ParcelUuid)?.uuid == service } == true
        if (!requests.complete(device.address, found, SystemClock.elapsedRealtime()) || !found) return
        // SDP locates an endpoint. The session authenticates the peer independently.
        queue.offer(NativeClassicDevice(classicAddress(device.address), device.name))
      }
    }
  }

  private fun enqueue(device: BluetoothDevice, nearby: Boolean = false) {
    if (device.type != BluetoothDevice.DEVICE_TYPE_CLASSIC && device.type != BluetoothDevice.DEVICE_TYPE_DUAL) return
    requests.offer(device.address, device, nearby)
  }

  @Suppress("DEPRECATION")
  private fun queryService(device: BluetoothDevice): Boolean =
    if (Build.VERSION.SDK_INT >= 37) {
      device.fetchUuids(BluetoothDevice.TRANSPORT_BREDR)
    } else {
      device.fetchUuidsWithSdp()
    }

  @Synchronized
  fun poll(): NativeClassicDevice? {
    val now = SystemClock.elapsedRealtime()
    if (!closed && now >= nextPermissionCheck) {
      nextPermissionCheck = now + 1_000
      if (TransportPermissions.classicDiscoveryRuntimePermissions().any {
          context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED
        }) stopWithFailure(SecurityException("Classic Bluetooth inquiry permission denied"))
    }
    failure?.let { throw it }
    queue.poll()?.let { return it }
    if (closed || requests.yieldingToDial(now)) return null
    try {
      requests.dispatch(now, ::queryService)
      if (!ownsInquiry && inquiryFinishedAt == null &&
        (requests.idle || now >= inquiryNotBefore)) {
        startInquiry(now)
      }
    } catch (error: Exception) {
      stopWithFailure(error)
      throw error
    }
    return null
  }

  @Synchronized
  private fun stopWithFailure(error: Exception) {
    if (closed) return
    failure = error
    close()
  }

  @Synchronized
  fun stopped(): Boolean {
    // A callback may have run between JNI poll() and stopped().
    if (failure != null || queue.isNotEmpty()) return false
    return closed || inquiryFinishedAt?.let {
      requests.idle || SystemClock.elapsedRealtime() - it >= 15_000
    } == true
  }

  @Synchronized
  override fun close() {
    if (closed) return
    closed = true
    if (registered) runCatching { context.unregisterReceiver(receiver) }
    if (ownsInquiry) runCatching { adapter.cancelDiscovery() }
    requests.clear()
    queue.clear()
  }

  private companion object {
    const val MAX_DEVICES = 64
    const val SDP_HEAD_START_MS = 500L
  }
}

internal class NativeClassicDevice(val address: ByteArray, val name: String?)

private class ClassicAdapterUnavailable : IOException("Classic Bluetooth adapter unavailable")

// Android serializes SDP requests and RFCOMM connects. Once queued at the OS,
// queries for unrelated offline devices can delay a user's selection for seconds.
// Keep the backlog here so closing the picker discards it immediately.
internal class ClassicSdpQueue<T>(private val capacity: Int) {
  private val waiting = ArrayDeque<Pair<String, T>>()
  private val seen = HashSet<String>()
  private var active: String? = null
  private var expires = 0L
  private var resumeAt = 0L

  val idle: Boolean get() = active == null && waiting.isEmpty()
  fun yieldingToDial(now: Long): Boolean = now < resumeAt

  fun offer(address: String, device: T, nearby: Boolean) {
    if (address in seen) {
      if (!nearby || !waiting.removeAll { it.first == address }) return
    } else {
      if (seen.size >= capacity) return
      seen.add(address)
    }
    if (nearby) waiting.addFirst(address to device) else waiting.addLast(address to device)
  }

  fun dispatch(now: Long, start: (T) -> Boolean) {
    if (yieldingToDial(now) || (active != null && now < expires)) return
    active = null
    while (waiting.isNotEmpty()) {
      val (address, device) = waiting.removeFirst()
      if (start(device)) {
        active = address
        expires = now + 12_000
        return
      }
      seen.remove(address)
    }
  }

  fun complete(address: String, found: Boolean, now: Long): Boolean {
    if (active != address) return false
    active = null
    if (found) resumeAt = now + 1_500
    return true
  }

  fun clear() {
    active = null
    waiting.clear()
    seen.clear()
  }
}
