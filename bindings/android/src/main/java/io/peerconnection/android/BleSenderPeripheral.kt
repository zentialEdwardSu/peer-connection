package io.peerconnection.android

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSet
import android.bluetooth.le.AdvertisingSetCallback
import android.bluetooth.le.AdvertisingSetParameters
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout

private const val DEFAULT_PERIPHERAL_ATT_MTU = 23

internal fun gattWriteStatus(matches: Boolean, prepared: Boolean, offset: Int, ready: Boolean,
  validValue: Boolean): Int = when {
  !matches || prepared -> BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED
  offset != 0 -> BluetoothGatt.GATT_INVALID_OFFSET
  !ready -> BluetoothGatt.GATT_WRITE_NOT_PERMITTED
  !validValue -> BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH
  else -> BluetoothGatt.GATT_SUCCESS
}

internal interface ControlPeripheralListener {
  fun onSubscribed(peer: String, mtu: Int): Long
  fun onRecord(link: Long, record: ByteArray)
  fun onMtu(link: Long, mtu: Int)
  fun onDisconnected(link: Long)
  fun onFailure(failure: Exception)
}

/** The ATT connection outlives any one CCCD subscription. */
internal class PeripheralPeer<Device>(val device: Device) {
  var mtu = DEFAULT_PERIPHERAL_ATT_MTU
  var link: Long? = null
    private set
  var disconnecting = false
    private set

  fun subscribe(open: (Int) -> Long) {
    if (!disconnecting && link == null) link = open(mtu)
  }

  fun unsubscribe(): Long? = link.also { link = null }

  fun startDisconnect() {
    disconnecting = true
  }
}

internal fun <Device> MutableMap<String, PeripheralPeer<Device>>.acceptPeripheralConnection(
  address: String,
  device: Device,
  capacity: Int,
): Boolean {
  val existing = this[address]
  if (existing != null && !existing.disconnecting) return true
  if (existing == null && size >= capacity) return false
  this[address] = PeripheralPeer(device)
  return true
}

/** Callbacks and revocation are serialized by the GATT server lock. */
internal class PeripheralNotification<Device>(val peer: PeripheralPeer<Device>) {
  private val result = CompletableDeferred<Int?>()
  var callbackReceived = false
    private set

  fun complete(status: Int) {
    callbackReceived = true
    result.complete(status)
  }

  fun revoke() {
    result.complete(null)
  }

  fun cancel() = result.cancel()

  suspend fun await(): Int? = result.await()
}

/** One GATT server and advertising set owned by one BLE generation. */
@SuppressLint("MissingPermission")
internal class BleSenderPeripheral(
  context: Context,
  private val hint: ByteArray?,
  private val listener: ControlPeripheralListener,
  private val profile: BleProfileConfig = BleProfileConfig(),
) : AutoCloseable {
  private val context = context.applicationContext
  private val manager = context.applicationContext.getSystemService(BluetoothManager::class.java)
  private val lock = Any()
  private val notifyLock = Mutex()
  private val peers = mutableMapOf<String, PeripheralPeer<BluetoothDevice>>()
  private val serviceAdded = CompletableDeferred<Int>()
  private val advertisingStarted = CompletableDeferred<Int>()
  private var server: BluetoothGattServer? = null
  private var control: BluetoothGattCharacteristic? = null
  private var descriptor: BluetoothGattDescriptor? = null
  private var advertising = false
  private var startingAdvertising = false
  private var advertisingReady: (() -> Unit)? = null
  private var pending: PeripheralNotification<BluetoothDevice>? = null
  private var notificationCompletionLost = false
  private var closed = false

  private inline fun gattCallback(action: () -> Unit) {
    try {
      synchronized(lock) { action() }
    } catch (failure: SecurityException) {
      listener.onFailure(failure)
    }
  }

  private fun unlink(peer: PeripheralPeer<BluetoothDevice>) {
    val link = peer.unsubscribe() ?: return
    pending?.takeIf { it.peer === peer }?.revoke()
    listener.onDisconnected(link)
  }

  private val callback = object : BluetoothGattServerCallback() {
    override fun onServiceAdded(status: Int, service: BluetoothGattService) {
      gattCallback {
        if (!closed && service.uuid == profile.serviceUuid) serviceAdded.complete(status)
      }
    }

    override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
      gattCallback {
        if (closed) return
        if (status == BluetoothGatt.GATT_SUCCESS && newState == BluetoothProfile.STATE_CONNECTED) {
          if (!peers.acceptPeripheralConnection(device.address, device, MAX_PEERS)) {
            server?.cancelConnection(device)
          }
        } else {
          peers.remove(device.address)?.let(::unlink)
        }
      }
    }

    override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
      gattCallback {
        if (closed || mtu !in DEFAULT_PERIPHERAL_ATT_MTU..517) return
        val peer = peers[device.address]?.takeUnless { it.disconnecting } ?: return
        peer.mtu = mtu
        peer.link?.let { listener.onMtu(it, mtu) }
      }
    }

    override fun onCharacteristicWriteRequest(
      device: BluetoothDevice,
      requestId: Int,
      characteristic: BluetoothGattCharacteristic,
      preparedWrite: Boolean,
      responseNeeded: Boolean,
      offset: Int,
      value: ByteArray,
    ) {
      gattCallback {
        if (closed) return
        val peer = peers[device.address]
        val link = peer?.link
        val status = gattWriteStatus(characteristic === control, preparedWrite, offset, link != null,
          value.size in 1..attValueLimit(peer?.mtu ?: DEFAULT_PERIPHERAL_ATT_MTU))
        if (responseNeeded && server?.sendResponse(device, requestId, status, 0, null) != true) {
          listener.onFailure(BleLinkException("GATT characteristic response refused"))
          return
        }
        if (status == BluetoothGatt.GATT_SUCCESS && link != null) listener.onRecord(link, value.copyOf())
      }
    }

    override fun onDescriptorWriteRequest(
      device: BluetoothDevice,
      requestId: Int,
      descriptor: BluetoothGattDescriptor,
      preparedWrite: Boolean,
      responseNeeded: Boolean,
      offset: Int,
      value: ByteArray,
    ) {
      gattCallback {
        if (closed) return
        val peer = peers[device.address]?.takeUnless { it.disconnecting }
        val enable = value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
        val disable = value.contentEquals(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)
        val status = gattWriteStatus(descriptor === this@BleSenderPeripheral.descriptor,
          preparedWrite, offset, peer != null && advertising, enable || disable)
        if (responseNeeded && server?.sendResponse(device, requestId, status, 0, null) != true) {
          listener.onFailure(BleLinkException("GATT CCCD response refused"))
          return
        }
        if (status != BluetoothGatt.GATT_SUCCESS || peer == null) return
        if (enable) {
          peer.subscribe { mtu -> listener.onSubscribed(device.address, mtu) }
        } else if (disable) {
          unlink(peer)
        }
      }
    }

    override fun onDescriptorReadRequest(
      device: BluetoothDevice,
      requestId: Int,
      offset: Int,
      descriptor: BluetoothGattDescriptor,
    ) {
      gattCallback {
        if (closed) return
        val status = when {
          descriptor !== this@BleSenderPeripheral.descriptor -> BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED
          offset != 0 -> BluetoothGatt.GATT_INVALID_OFFSET
          peers[device.address] == null -> BluetoothGatt.GATT_READ_NOT_PERMITTED
          else -> BluetoothGatt.GATT_SUCCESS
        }
        val value = when {
          status != BluetoothGatt.GATT_SUCCESS -> null
          peers[device.address]?.link != null -> BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
          else -> BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE
        }
        server?.sendResponse(device, requestId, status, 0, value)
      }
    }

    override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) {
      gattCallback {
        if (!closed) server?.sendResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, 0, null)
      }
    }

    override fun onNotificationSent(device: BluetoothDevice, status: Int) {
      gattCallback {
        pending?.takeIf { it.peer.device.address == device.address }?.complete(status)
      }
    }
  }

  private val advertiseCallback = object : AdvertisingSetCallback() {
    override fun onAdvertisingSetStarted(set: AdvertisingSet?, txPower: Int, status: Int) {
      synchronized(lock) {
        startingAdvertising = false
        if (closed) {
          if (set == null && status != ADVERTISE_SUCCESS) advertisingStopped.complete(Unit)
          else runCatching { manager?.adapter?.bluetoothLeAdvertiser?.stopAdvertisingSet(this) }
          return
        }
        advertising = status == ADVERTISE_SUCCESS && set != null
        if (advertising) advertisingReady?.invoke()
        advertisingReady = null
        advertisingStarted.complete(if (advertising) ADVERTISE_SUCCESS else -1)
      }
    }

    override fun onAdvertisingSetStopped(set: AdvertisingSet?) {
      synchronized(lock) {
        advertisingStopped.complete(Unit)
        if (!closed && advertising) {
          advertising = false
          listener.onFailure(BleLinkException("BLE advertising stopped"))
        }
      }
    }
  }

  /** Reports readiness after both service registration and advertising have completed. */
  suspend fun start(onReady: (Boolean) -> Unit) {
    val bluetooth = manager ?: throw BleUnsupportedException("Bluetooth is unavailable")
    val adapter = bluetooth.adapter ?: throw BleUnsupportedException("Bluetooth is unavailable")
    if (!adapter.isEnabled) throw BleUnavailableException("Bluetooth is off")
    val advertiser = adapter.bluetoothLeAdvertiser ?: throw BleUnsupportedException("BLE advertising is unavailable")
    synchronized(lock) {
      check(!closed && server == null)
      val cccd = BluetoothGattDescriptor(
        profile.cccdUuid,
        BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
      )
      val characteristic = BluetoothGattCharacteristic(
        profile.controlUuid,
        BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE or
          BluetoothGattCharacteristic.PROPERTY_NOTIFY,
        BluetoothGattCharacteristic.PERMISSION_WRITE,
      ).apply { addDescriptor(cccd) }
      val service = BluetoothGattService(profile.serviceUuid, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        .apply { addCharacteristic(characteristic) }
      descriptor = cccd
      control = characteristic
      val opened = bluetooth.openGattServer(context, callback) ?: throw BleUnavailableException("GATT server unavailable")
      server = opened
      if (!opened.addService(service)) throw BleLinkException("GATT service registration refused")
    }
    if (withTimeout(START_TIMEOUT_MS) { serviceAdded.await() } != BluetoothGatt.GATT_SUCCESS) {
      throw BleLinkException("GATT service registration failed")
    }
    val advertisedHint = hint?.takeIf { it.size <= LEGACY_SERVICE_DATA_LIMIT }
    synchronized(lock) {
      check(!closed)
      val parameters = AdvertisingSetParameters.Builder()
        .setLegacyMode(true)
        .setConnectable(true)
        .setScannable(true)
        .setInterval(AdvertisingSetParameters.INTERVAL_LOW)
        .setTxPowerLevel(AdvertisingSetParameters.TX_POWER_MEDIUM)
        .build()
      val uuid = ParcelUuid(profile.serviceUuid)
      val data = AdvertiseData.Builder().addServiceUuid(uuid).build()
      val response = advertisedHint?.let { AdvertiseData.Builder().addServiceData(uuid, it).build() }
      advertisingReady = { onReady(hint == null || advertisedHint != null) }
      advertiser.startAdvertisingSet(parameters, data, response, null, null, advertiseCallback)
      startingAdvertising = true
    }
    if (withTimeout(START_TIMEOUT_MS) { advertisingStarted.await() } != AdvertisingSetCallback.ADVERTISE_SUCCESS) {
      throw BleLinkException("BLE advertising start failed")
    }
  }

  suspend fun notify(link: Long, record: ByteArray) = notifyLock.withLock {
    val notification = synchronized(lock) {
      if (notificationCompletionLost) throw BleLinkException("GATT notification completion lost")
      val peer = peers.values.firstOrNull { it.link == link } ?: throw BleLinkException("BLE link is closed")
      val characteristic = control ?: throw BleLinkException("GATT server is closed")
      val active = server ?: throw BleLinkException("GATT server is closed")
      require(record.size in 1..attValueLimit(peer.mtu))
      val notification = PeripheralNotification(peer)
      pending = notification
      val accepted = try {
        if (Build.VERSION.SDK_INT >= 33) {
          active.notifyCharacteristicChanged(peer.device, characteristic, false, record) == BluetoothStatusCodes.SUCCESS
        } else {
          @Suppress("DEPRECATION")
          characteristic.value = record
          @Suppress("DEPRECATION")
          active.notifyCharacteristicChanged(peer.device, characteristic, false)
        }
      } catch (failure: Exception) {
        pending = null
        throw failure
      }
      if (!accepted) {
        pending = null
        throw BleLinkException("GATT notification refused")
      }
      notification
    }
    try {
      val status = withTimeout(NOTIFY_TIMEOUT_MS) { notification.await() }
        ?: throw BleLinkException("GATT subscription closed during notification")
      if (status != BluetoothGatt.GATT_SUCCESS) throw GattStatusException("notification", status)
      synchronized(lock) {
        if (closed) throw BleLinkException("BLE link is closed")
      }
    } finally {
      synchronized(lock) {
        if (pending === notification) {
          pending = null
          if (!closed && !notification.callbackReceived) {
            // The callback carries only the device address. Retire this server before another
            // notification could mistake the late completion for its own.
            notificationCompletionLost = true
            listener.onFailure(BleLinkException("GATT notification completion lost"))
          }
        }
      }
    }
  }

  fun disconnect(link: Long): Unit = synchronized(lock) {
    val peer = peers.values.firstOrNull { it.link == link } ?: return
    peer.startDisconnect()
    peers.remove(peer.device.address)
    unlink(peer)
    server?.cancelConnection(peer.device)
  }

  /** Waits for Android to acknowledge stopping an active advertising set. */
  suspend fun stop() {
    if (closeRadio()) withTimeout(START_TIMEOUT_MS) { advertisingStopped.await() }
  }

  override fun close() {
    runCatching { closeRadio() }
  }

  private val advertisingStopped = CompletableDeferred<Unit>()

  private fun closeRadio(): Boolean = synchronized(lock) {
    if (closed) return@synchronized false
    closed = true
    serviceAdded.cancel()
    advertisingStarted.cancel()
    pending?.cancel()
    pending = null
    peers.clear()
    val needsStop = advertising || startingAdvertising
    try {
      val advertiser = manager?.adapter?.bluetoothLeAdvertiser
      check(!needsStop || advertiser != null) { "BLE advertising stop unavailable" }
      advertiser?.stopAdvertisingSet(advertiseCallback)
    } finally {
      val opened = server
      server = null
      control = null
      descriptor = null
      // Unregister the attribute handles while this server is still registered.
      // Some stacks retain the old handle -> server mapping after close alone.
      try {
        opened?.clearServices()
      } finally {
        opened?.close()
      }
    }
    needsStop
  }

  private companion object {
    const val MAX_PEERS = 8
    const val START_TIMEOUT_MS = 5_000L
    const val NOTIFY_TIMEOUT_MS = 2_000L
    const val LEGACY_SERVICE_DATA_LIMIT = 13
  }
}
