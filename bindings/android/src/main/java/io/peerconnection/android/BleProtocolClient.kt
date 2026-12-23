package io.peerconnection.android

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import no.nordicsemi.android.ble.BleManager
import no.nordicsemi.android.ble.ConnectRequest
import no.nordicsemi.android.ble.Request
import no.nordicsemi.android.ble.callback.FailCallback
import no.nordicsemi.android.ble.observer.ConnectionObserver
import java.util.concurrent.atomic.AtomicBoolean

class BleUnsupportedException(message: String = "Peer does not expose the Transport control characteristic") :
  IllegalStateException(message)

open class BleLinkException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

internal class GattStatusException(stage: String, val status: Int) :
  BleLinkException("GATT $stage failed (status $status)")

internal class GattCloseException(cause: Throwable) : BleLinkException("GATT client close failed", cause)
internal class BleOverflowException : BleLinkException("BLE receive queue overflow")

internal fun retryableGattStatus(status: Int): Boolean = status == 133 || status == 62 || status == 143
internal fun attValueLimit(mtu: Int): Int = (mtu - 3).coerceIn(0, 512)

private fun requireConnectPermission(context: Context) {
  if (Build.VERSION.SDK_INT >= 31 &&
    context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
    throw SecurityException("Bluetooth Connect permission is required")
  }
}

/** GATT Central for the Transport control characteristic, carrying opaque V5 bootstrap packets. */
@SuppressLint("MissingPermission")
class BleProtocolClient private constructor(
  private val context: Context,
  private val device: BluetoothDevice,
  private val profile: BleProfileConfig,
  private val autoConnect: Boolean,
) : AutoCloseable {
  private class Target(val gatt: BluetoothGatt, val control: BluetoothGattCharacteristic, val cccd: BluetoothGattDescriptor)

  private val incoming = BleValueInbox()
  private val writeLock = Mutex()
  private val mtuLock = Any()
  private val connected = CompletableDeferred<Unit>()
  private val ready = CompletableDeferred<Unit>()
  private val gattClosed = CompletableDeferred<Result<Unit>>()
  private val closed = AtomicBoolean()
  private val thread = HandlerThread("Peer BLE GATT").apply { start() }
  private val handler = Handler(thread.looper)
  private val manager = try { Central() } catch (failure: Throwable) {
    thread.quitSafely()
    throw failure
  }
  @Volatile private var subscribed = false
  @Volatile private var negotiatedMtu = 23
  private var mtuListener: ((Int) -> Unit)? = null
  private lateinit var connection: ConnectRequest
  private var wasConnected = false // These two flags are confined to the Nordic callback handler.
  private var disconnectObserved = false

  val maxRecordBytes: Int get() = attValueLimit(negotiatedMtu)
  val address: String get() = device.address
  val mtu: Int get() = negotiatedMtu

  private inner class Central : BleManager(context, handler), ConnectionObserver {
    @Volatile var target: Target? = null
      private set

    init { setConnectionObserver(this) }

    // The request-level callback sees our own MTU request. The GATT hook also sees MTU updates
    // initiated by another Android GATT client sharing this physical link.
    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun getGattCallback() = object : BleManagerGattCallback() {
      override fun isRequiredServiceSupported(gatt: BluetoothGatt): Boolean {
        val control = gatt.getService(profile.serviceUuid)?.getCharacteristic(profile.controlUuid)
        val descriptor = control?.getDescriptor(profile.cccdUuid)
        val writeProperties = BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE
        if (control == null || descriptor == null || control.properties and BluetoothGattCharacteristic.PROPERTY_NOTIFY == 0 ||
          control.properties and writeProperties == 0) {
          failOpen(BleUnsupportedException())
          return false
        }
        target = Target(gatt, control, descriptor)
        return true
      }

      override fun onServicesInvalidated() { target = null }

      override fun onMtuChanged(gatt: BluetoothGatt, newMtu: Int) {
        if (closed.get() || newMtu !in 23..517) return
        val listener = synchronized(mtuLock) {
          if (newMtu == negotiatedMtu) return
          negotiatedMtu = newMtu
          mtuListener
        }
        listener?.invoke(newMtu)
      }
    }

    fun negotiateMtu() = requestMtu(517)

    fun subscription(target: Target, enable: Boolean): Request {
      if (enable) {
        setNotificationCallback(target.control).with { _, data ->
          val value = data.value
          if (!closed.get() && subscribed && this.target === target) {
            if (value == null || value.size !in 1..maxRecordBytes) {
              incoming.close(BleLinkException("Invalid BLE notification length"))
            } else incoming.offer(value)
          }
        }
        // BleManager's enableNotifications only writes the standard descriptor. A custom profile
        // may supply a different CCCD. Use the Nordic queue for both variants.
        check(target.gatt.setCharacteristicNotification(target.control, true)) { "Could not enable control notifications" }
      }
      return writeDescriptor(target.cccd, if (enable) BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
        else BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)
    }

    fun write(target: Target, record: ByteArray): Request {
      val type = if (target.control.properties and BluetoothGattCharacteristic.PROPERTY_WRITE != 0) {
        BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
      } else BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
      return writeCharacteristic(target.control, record, type)
    }

    override fun onDeviceConnecting(device: BluetoothDevice) = Unit
    override fun onDeviceConnected(device: BluetoothDevice) {
      wasConnected = true
      connected.complete(Unit)
    }
    override fun onDeviceReady(device: BluetoothDevice) { ready.complete(Unit) }
    override fun onDeviceDisconnecting(device: BluetoothDevice) = Unit

    override fun onDeviceFailedToConnect(device: BluetoothDevice, reason: Int) {
      // Auto-connect's ConnectRequest finishes when the system starts waiting for the peer.
      if (autoConnect) failOpen(when (reason) {
        ConnectionObserver.REASON_NOT_SUPPORTED -> BleUnsupportedException()
        ConnectionObserver.REASON_TIMEOUT -> GattStatusException("connect", FailCallback.REASON_TIMEOUT)
        else -> BleLinkException("GATT connection failed (reason $reason)")
      })
    }

    override fun onDeviceDisconnected(device: BluetoothDevice, reason: Int) {
      disconnectObserved = true
      val failure = BleLinkException("GATT disconnected (reason $reason)")
      failOpen(failure)
      incoming.close(failure.takeUnless { reason == ConnectionObserver.REASON_SUCCESS ||
        reason == ConnectionObserver.REASON_TERMINATE_LOCAL_HOST })
    }
  }

  internal fun observeMtu(listener: (Int) -> Unit): Int = synchronized(mtuLock) {
    mtuListener = listener
    negotiatedMtu
  }

  private fun failOpen(failure: Exception) {
    connected.completeExceptionally(failure)
    ready.completeExceptionally(failure)
  }

  private fun statusFailure(stage: String, status: Int): Exception {
    try { requireConnectPermission(context) } catch (failure: SecurityException) { return failure }
    return when (status) {
      FailCallback.REASON_DEVICE_NOT_SUPPORTED -> BleUnsupportedException()
      FailCallback.REASON_BLUETOOTH_DISABLED -> BleUnavailableException("Bluetooth is off")
      else -> GattStatusException(stage, status)
    }
  }

  private suspend fun Request.await(stage: String, timeout: Long, optional: Boolean = false, onDone: () -> Unit = {}) {
    if (closed.get()) throw BleLinkException("GATT is closed")
    requireConnectPermission(context)
    val result = CompletableDeferred<Unit>()
    done { onDone(); result.complete(Unit) }
      .fail { _, status -> result.completeExceptionally(statusFailure(stage, status)) }
      .invalid { result.completeExceptionally(BleLinkException("GATT refused $stage")) }
      .enqueue()
    if (withTimeoutOrNull(timeout) { result.await() } == null && !optional) {
      throw BleLinkException("GATT $stage timed out")
    }
  }

  private suspend fun open(connectTimeoutMillis: Long) {
    connection = manager.connect(device).useAutoConnect(autoConnect, false)
      .fail { _, status -> failOpen(statusFailure("connect", status)) }
      .invalid { failOpen(BleLinkException("GATT refused connect")) }
    connection.enqueue()
    val connectionBudget = if (autoConnect) 30_000L else connectTimeoutMillis
    withTimeoutOrNull(connectionBudget) { connected.await() }
      ?: throw GattStatusException("connect", FailCallback.REASON_TIMEOUT)
    withTimeoutOrNull(6_000L) { ready.await() } ?: throw BleLinkException("GATT service discovery timed out")
    try {
      manager.negotiateMtu().await("MTU request", 1_500L, optional = true)
    } catch (failure: GattStatusException) {
      // An explicitly rejected request retired from Nordic's queue leaves the default MTU usable.
      if (failure.status in listOf(5, 8, 15) ||
        (failure.status < 0 && failure.status != FailCallback.REASON_NULL_ATTRIBUTE)) throw failure
    }
    val target = manager.target ?: throw BleLinkException("GATT is not ready")
    manager.subscription(target, true).await("subscription", 3_000L) { subscribed = true }
  }

  /** Writes one record and waits until the stack accepted it. */
  suspend fun send(record: ByteArray) = writeLock.withLock {
    require(record.size in 1..maxRecordBytes) {
      "Record ${record.size} is outside the negotiated packet size $maxRecordBytes"
    }
    val target = manager.target ?: throw BleLinkException("GATT is not ready")
    try {
      repeat(6) { attempt ->
        try {
          manager.write(target, record).await("write", 2_000L)
          return@withLock
        } catch (failure: GattStatusException) {
          // Nordic reports a rejected Android write submission as REASON_NULL_ATTRIBUTE.
          if (failure.status != FailCallback.REASON_NULL_ATTRIBUTE || manager.target !== target || attempt == 5) throw failure
          delay(8L * (attempt + 1))
        }
      }
    } catch (failure: Exception) {
      closeWithFailure(failure)
      throw failure
    }
  }

  suspend fun receive(): ByteArray? = incoming.receive()

  internal suspend fun unsubscribe(): Unit = withTimeout(1_000L) {
    writeLock.withLock {
      if (closed.get()) return@withLock
      val target = manager.target ?: return@withLock
      if (!subscribed) return@withLock
      manager.subscription(target, false).await("unsubscribe", 1_000L) { subscribed = false }
      target.gatt.setCharacteristicNotification(target.control, false)
    }
  }

  override fun close() = closeWithFailure(null)

  internal suspend fun awaitGattClose() = gattClosed.await().getOrThrow()

  private fun closeWithFailure(failure: Throwable?) {
    if (!closed.compareAndSet(false, true)) return
    incoming.close(failure)
    handler.post {
      fun finish(stopFailure: Throwable? = null) {
        if (gattClosed.isCompleted) return
        val result = runCatching { manager.close(); requireConnectPermission(context) }
        val cause = stopFailure ?: result.exceptionOrNull()
        gattClosed.complete(if (cause == null) Result.success(Unit) else Result.failure(GattCloseException(cause)))
        thread.quitSafely()
      }
      try {
        if (!wasConnected && !manager.isConnected) {
          if (::connection.isInitialized) connection.cancelPendingConnection()
          finish()
          return@post
        }
        handler.postDelayed({ finish(BleLinkException("GATT disconnect was not confirmed")) }, 1_500L)
        manager.disconnect().timeout(1_000L)
          .done { finish() }
          .fail { _, status -> finish(statusFailure("disconnect", status)) }
          .invalid { finish(if (disconnectObserved) null else BleLinkException("GATT disconnect was not confirmed")) }
          .enqueue()
      } catch (failure: Exception) {
        finish(failure)
      }
    }
  }

  companion object {
    private const val CONNECT_ATTEMPTS = 2

    /** Opens a ready link. A transient connection failure gets one retry with a fresh manager. */
    suspend fun connect(
      context: Context,
      address: String,
      autoConnect: Boolean = false,
      profile: BleProfileConfig = BleProfileConfig(),
      attempts: Int = CONNECT_ATTEMPTS,
      connectTimeoutMillis: Long = 6_000L,
    ): BleProtocolClient {
      val app = context.applicationContext
      requireConnectPermission(app)
      val adapter = app.getSystemService(BluetoothManager::class.java)?.adapter
        ?: throw BleUnsupportedException("Bluetooth is unavailable")
      if (!adapter.isEnabled) throw BleUnavailableException("Bluetooth is off")
      val remote = adapter.getRemoteDevice(address)
      val limit = attempts.coerceIn(1, CONNECT_ATTEMPTS)
      repeat(limit) { attempt ->
        val client = BleProtocolClient(app, remote, profile, autoConnect)
        try {
          client.open(connectTimeoutMillis)
          return client
        } catch (failure: Throwable) {
          client.close()
          withContext(NonCancellable) {
            try { client.awaitGattClose() } catch (unconfirmed: GattCloseException) {
              unconfirmed.addSuppressed(failure)
              throw unconfirmed
            }
          }
          val transient = failure is GattStatusException &&
            (failure.status == FailCallback.REASON_TIMEOUT || retryableGattStatus(failure.status))
          if (!transient || attempt + 1 == limit) throw failure
          delay(250L)
        }
      }
      error("GATT attempt limit exhausted")
    }
  }
}
