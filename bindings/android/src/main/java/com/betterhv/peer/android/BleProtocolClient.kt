package com.betterhv.peer.android

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.content.Context
import android.os.Build
import android.util.Log
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

class BleUnsupportedException(message: String = "Peer does not expose the Transport control characteristic") :
  IllegalStateException(message)

open class BleLinkException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

internal class GattStatusException(stage: String, val status: Int) :
  BleLinkException("GATT $stage failed (status $status)")

internal class GattConnectTimeout : BleLinkException("GATT connection timed out")

internal class BleOverflowException : BleLinkException("BLE receive queue overflow")

internal fun retryableGattStatus(status: Int): Boolean = status == 133 || status == 62 || status == 143
internal fun attValueLimit(mtu: Int): Int = (mtu - 3).coerceIn(0, 512)

/**
 * GATT client for the Transport control characteristic, carrying opaque V5 bootstrap packets.
 *
 * Android allows exactly one outstanding GATT operation per connection, so every step waits for
 * its callback: connect → MTU → service discovery → CCCD write. Each record write waits for
 * `onCharacteristicWrite` too; without that, a burst of fragments is silently dropped as busy.
 */
class BleProtocolClient private constructor(
  private val context: Context,
  private val device: BluetoothDevice,
  private val profile: BleProfileConfig,
) : AutoCloseable {
  private val incoming = BleValueInbox()
  private val writeLock = Mutex()
  private val instanceLock = Any()
  private val disconnected = CompletableDeferred<Unit>()
  private val gattClosed = CompletableDeferred<Result<Unit>>()
  @Volatile private var gatt: BluetoothGatt? = null
  @Volatile private var control: BluetoothGattCharacteristic? = null
  @Volatile private var subscribed = false
  @Volatile private var pending: CompletableDeferred<Int>? = null
  @Volatile private var pendingKind = Op.NONE
  @Volatile private var negotiatedMtu = DEFAULT_ATT_MTU
  private var mtuListener: ((Int) -> Unit)? = null
  @Volatile private var closed = false

  private enum class Op { NONE, CONNECT, MTU, SERVICES, DESCRIPTOR, WRITE, UNSUBSCRIBE }

  val maxRecordBytes: Int get() = attValueLimit(negotiatedMtu)

  val address: String get() = device.address
  val mtu: Int get() = negotiatedMtu

  private val callback = object : BluetoothGattCallback() {
    override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
      if (!current(gatt)) return
      if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
        complete(Op.CONNECT, status)
      } else if (newState == BluetoothProfile.STATE_DISCONNECTED || status != BluetoothGatt.GATT_SUCCESS) {
        val failure = GattStatusException("connection", status)
        disconnected.complete(Unit)
        pending?.completeExceptionally(failure)
        incoming.close(if (status == BluetoothGatt.GATT_SUCCESS) null else failure)
      }
    }

    override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
      val listener = synchronized(instanceLock) {
        if (!current(gatt)) return
        val changed = status == BluetoothGatt.GATT_SUCCESS && mtu in DEFAULT_ATT_MTU..MAX_MTU &&
          mtu != negotiatedMtu
        if (changed) negotiatedMtu = mtu
        complete(Op.MTU, status)
        if (changed) mtuListener else null
      }
      listener?.invoke(mtu)
    }

    override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
      if (current(gatt)) complete(Op.SERVICES, status)
    }

    override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
      if (!current(gatt) || descriptor.uuid != profile.cccdUuid || descriptor.characteristic !== control) return
      when (pendingKind) {
        Op.DESCRIPTOR -> {
          subscribed = status == BluetoothGatt.GATT_SUCCESS
          complete(Op.DESCRIPTOR, status)
        }
        Op.UNSUBSCRIBE -> {
          if (status == BluetoothGatt.GATT_SUCCESS) subscribed = false
          complete(Op.UNSUBSCRIBE, status)
        }
        else -> Unit
      }
    }

    override fun onCharacteristicWrite(
      gatt: BluetoothGatt,
      characteristic: BluetoothGattCharacteristic,
      status: Int,
    ) {
      if (current(gatt) && characteristic === control) complete(Op.WRITE, status)
    }

    @Deprecated("API 33 callback")
    override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
      @Suppress("DEPRECATION")
      accept(gatt, characteristic, characteristic.value ?: return)
    }

    override fun onCharacteristicChanged(
      gatt: BluetoothGatt,
      characteristic: BluetoothGattCharacteristic,
      value: ByteArray,
    ) = accept(gatt, characteristic, value)

    private fun accept(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
      if (!current(gatt) || !subscribed || characteristic !== control) return
      if (value.isEmpty() || value.size > maxRecordBytes) {
        incoming.close(BleLinkException("Invalid BLE notification length"))
      } else {
        incoming.offer(value)
      }
    }
  }

  private fun current(callbackGatt: BluetoothGatt): Boolean =
    synchronized(instanceLock) { !closed && gatt === callbackGatt }

  internal fun observeMtu(listener: (Int) -> Unit): Int = synchronized(instanceLock) {
    mtuListener = listener
    negotiatedMtu
  }

  private fun complete(op: Op, status: Int) {
    if (pendingKind == op) pending?.complete(status)
  }

  /** Runs one GATT operation and waits for its callback status. */
  private suspend fun await(op: Op, timeoutMillis: Long, start: () -> Boolean): Int {
    if (closed || disconnected.isCompleted) throw BleLinkException("GATT disconnected")
    val waiter = CompletableDeferred<Int>()
    pending = waiter
    pendingKind = op
    try {
      if (!start()) throw BleLinkException("GATT refused $op")
      return withTimeoutOrNull(timeoutMillis) { waiter.await() } ?: if (op == Op.CONNECT) {
        throw GattConnectTimeout()
      } else {
        throw BleLinkException("GATT $op timed out after $timeoutMillis ms")
      }
    } finally {
      pendingKind = Op.NONE
      pending = null
    }
  }

  @SuppressLint("MissingPermission")
  @Suppress("DEPRECATION")
  private suspend fun open(autoConnect: Boolean, connectTimeoutMillis: Long) {
    var active: BluetoothGatt? = null
    val connectStatus = await(Op.CONNECT, if (autoConnect) AUTO_CONNECT_TIMEOUT_MILLIS else connectTimeoutMillis) {
      synchronized(instanceLock) {
        active = device.connectGatt(context, autoConnect, callback, BluetoothDevice.TRANSPORT_LE)
        gatt = active
        active != null
      }
    }
    val connected = checkNotNull(active)
    if (connectStatus != BluetoothGatt.GATT_SUCCESS) throw GattStatusException("connect", connectStatus)
    connected.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_HIGH)
    try {
      await(Op.MTU, MTU_TIMEOUT_MILLIS) { connected.requestMtu(MAX_MTU) }
    } catch (error: BleLinkException) {
      if (error is GattStatusException || disconnected.isCompleted) throw error
      // Rejected or unanswered MTU requests leave the session at the ATT default.
    }
    val servicesStatus = await(Op.SERVICES, SERVICE_TIMEOUT_MILLIS) { connected.discoverServices() }
    if (servicesStatus != BluetoothGatt.GATT_SUCCESS) throw GattStatusException("service discovery", servicesStatus)
    val characteristic = connected.getService(profile.serviceUuid)?.getCharacteristic(profile.controlUuid)
      ?: throw BleUnsupportedException()
    val writeProperties = BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE
    if (characteristic.properties and BluetoothGattCharacteristic.PROPERTY_NOTIFY == 0 ||
      characteristic.properties and writeProperties == 0) throw BleUnsupportedException("Control properties are unsupported")
    control = characteristic
    if (!connected.setCharacteristicNotification(characteristic, true)) {
      throw BleLinkException("Could not enable control notifications")
    }
    val descriptor = characteristic.getDescriptor(profile.cccdUuid)
      ?: throw BleLinkException("Control characteristic has no CCCD")
    val cccdStatus = await(Op.DESCRIPTOR, DESCRIPTOR_TIMEOUT_MILLIS) {
      writeDescriptor(connected, descriptor, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
    }
    if (cccdStatus != BluetoothGatt.GATT_SUCCESS) throw GattStatusException("subscription", cccdStatus)
  }

  @SuppressLint("MissingPermission")
  private fun writeDescriptor(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, value: ByteArray): Boolean =
    if (Build.VERSION.SDK_INT >= 33) {
      val result = gatt.writeDescriptor(descriptor, value)
      if (result == BluetoothStatusCodes.ERROR_MISSING_BLUETOOTH_CONNECT_PERMISSION) {
        throw SecurityException("Bluetooth Connect permission is required")
      }
      result == BluetoothStatusCodes.SUCCESS
    } else {
      @Suppress("DEPRECATION")
      descriptor.value = value
      @Suppress("DEPRECATION")
      gatt.writeDescriptor(descriptor)
    }

  /** Writes one record and waits until the stack accepted it. */
  @SuppressLint("MissingPermission")
  suspend fun send(record: ByteArray) {
    require(record.size in 1..maxRecordBytes) {
      "Record ${record.size} is outside the negotiated packet size $maxRecordBytes"
    }
    writeLock.withLock {
      val active = gatt ?: throw BleLinkException("GATT is closed")
      val characteristic = control ?: throw BleLinkException("GATT is not ready")
      try {
        repeat(WRITE_ATTEMPTS) { attempt ->
          var busy = false
          val status = try {
            await(Op.WRITE, WRITE_TIMEOUT_MILLIS) {
              val started = write(active, characteristic, record)
              busy = Build.VERSION.SDK_INT >= 33 && started == BluetoothStatusCodes.ERROR_GATT_WRITE_REQUEST_BUSY
              if (Build.VERSION.SDK_INT >= 33 && started == BluetoothStatusCodes.ERROR_MISSING_BLUETOOTH_CONNECT_PERMISSION) {
                throw SecurityException("Bluetooth Connect permission is required")
              }
              started == BluetoothStatusCodes.SUCCESS
            }
          } catch (failure: BleLinkException) {
            if (!busy) throw failure
            null
          }
          if (status == BluetoothGatt.GATT_SUCCESS) return
          if (status != null) throw GattStatusException("write", status)
          delay(BUSY_BACKOFF_MILLIS * (attempt + 1))
        }
        throw BleLinkException("GATT write was busy repeatedly")
      } catch (failure: Exception) {
        // Retire the GATT instance so a late completion cannot satisfy a future write.
        closeWithFailure(failure)
        throw failure
      }
    }
  }

  @SuppressLint("MissingPermission")
  private fun write(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, record: ByteArray): Int {
    val type = if (characteristic.properties and BluetoothGattCharacteristic.PROPERTY_WRITE != 0) {
      BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
    } else {
      BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
    }
    return if (Build.VERSION.SDK_INT >= 33) {
      gatt.writeCharacteristic(characteristic, record, type)
    } else {
      @Suppress("DEPRECATION")
      characteristic.writeType = type
      @Suppress("DEPRECATION")
      characteristic.value = record
      @Suppress("DEPRECATION")
      if (gatt.writeCharacteristic(characteristic)) BluetoothStatusCodes.SUCCESS else -1
    }
  }

  suspend fun receive(): ByteArray? = incoming.receive()

  @SuppressLint("MissingPermission")
  internal suspend fun unsubscribe(): Unit = withTimeout(UNSUBSCRIBE_TIMEOUT_MILLIS) {
    writeLock.withLock {
      val active = gatt ?: return@withLock
      val characteristic = control ?: return@withLock
      if (!subscribed) return@withLock
      val descriptor = characteristic.getDescriptor(profile.cccdUuid)
        ?: throw BleLinkException("Control characteristic has no CCCD")
      val status = await(Op.UNSUBSCRIBE, UNSUBSCRIBE_TIMEOUT_MILLIS) {
        writeDescriptor(active, descriptor, BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)
      }
      if (status != BluetoothGatt.GATT_SUCCESS) throw GattStatusException("unsubscribe", status)
      active.setCharacteristicNotification(characteristic, false)
    }
  }

  @SuppressLint("MissingPermission")
  override fun close() = closeWithFailure(null)

  internal suspend fun awaitGattClose() = gattClosed.await().getOrThrow()

  @SuppressLint("MissingPermission")
  private fun closeWithFailure(failure: Throwable?) {
    val active = synchronized(instanceLock) {
      if (closed) return
      closed = true
      gatt.also { gatt = null }
    }
    pending?.completeExceptionally(BleLinkException("Link closed"))
    incoming.close(failure)
    disconnected.complete(Unit)
    control = null
    val disconnectFailure = runCatching { active?.disconnect() }.exceptionOrNull()
    val closeFailure = runCatching { active?.close() }.exceptionOrNull()
    gattClosed.complete((closeFailure ?: disconnectFailure)?.let { Result.failure(it) } ?: Result.success(Unit))
  }

  companion object {
    private const val TAG = "TransportBle"
    private const val MAX_MTU = 517
    private const val DEFAULT_ATT_MTU = 23
    private const val CONNECT_TIMEOUT_MILLIS = 6_000L
    private const val AUTO_CONNECT_TIMEOUT_MILLIS = 30_000L
    private const val MTU_TIMEOUT_MILLIS = 1_500L
    private const val SERVICE_TIMEOUT_MILLIS = 6_000L
    private const val DESCRIPTOR_TIMEOUT_MILLIS = 3_000L
    private const val UNSUBSCRIBE_TIMEOUT_MILLIS = 1_000L
    private const val WRITE_TIMEOUT_MILLIS = 2_000L
    private const val WRITE_ATTEMPTS = 6
    private const val BUSY_BACKOFF_MILLIS = 8L
    private const val CONNECT_ATTEMPTS = 2

    /**
     * Opens a ready link. Android's `GATT_ERROR (133)` on the first connect after a scan is
     * common and transient, so one retry is made with a fresh `BluetoothGatt`.
     */
    suspend fun connect(
      context: Context,
      address: String,
      autoConnect: Boolean = false,
      profile: BleProfileConfig = BleProfileConfig(),
      attempts: Int = CONNECT_ATTEMPTS,
      connectTimeoutMillis: Long = CONNECT_TIMEOUT_MILLIS,
    ): BleProtocolClient {
      val manager = context.applicationContext.getSystemService(BluetoothManager::class.java)
      val adapter = manager?.adapter ?: throw BleUnsupportedException("Bluetooth is unavailable")
      if (!adapter.isEnabled) throw BleUnavailableException("Bluetooth is off")
      val remote = adapter.getRemoteDevice(address)
      val limit = attempts.coerceIn(1, CONNECT_ATTEMPTS)
      repeat(limit) { attempt ->
        val client = BleProtocolClient(context.applicationContext, remote, profile)
        try {
          val started = System.nanoTime()
          client.open(autoConnect, connectTimeoutMillis)
          Log.i(TAG, "GATT link ready mtu=${client.mtu} in ${(System.nanoTime() - started) / 1_000_000} ms")
          return client
        } catch (error: Throwable) {
          client.close()
          Log.w(TAG, "GATT link attempt ${attempt + 1} failed: ${error.message}")
          val transient = error is GattConnectTimeout || error is GattStatusException && retryableGattStatus(error.status)
          if (!transient || attempt + 1 == limit) throw error
          delay(RETRY_DELAY_MILLIS)
        }
      }
      error("GATT attempt limit exhausted")
    }

    private const val RETRY_DELAY_MILLIS = 250L
  }
}
