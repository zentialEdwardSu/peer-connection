package io.peerconnection.android

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import android.os.SystemClock
import java.util.UUID
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap

/** One rolling budget for every scanner in the process, including rapid picker restarts. */
internal class BleScanBudget {
  private val starts = ArrayDeque<Long>()
  private var retryAt = 0L

  @Synchronized
  fun reserve(now: Long): Long {
    while (starts.isNotEmpty() && now - starts.first() >= WINDOW_MS) starts.removeFirst()
    val available = if (starts.size >= 5) maxOf(retryAt, starts.first() + WINDOW_MS) else retryAt
    if (now < available) return available - now
    starts.addLast(now)
    return 0
  }

  @Synchronized
  fun failed(errorCode: Int, now: Long) {
    // Android can count starts made outside this SDK, including before process restart.
    if (errorCode == ScanCallback.SCAN_FAILED_SCANNING_TOO_FREQUENTLY) retryAt = now + WINDOW_MS
  }

  private companion object {
    const val WINDOW_MS = 30_500L
  }
}

private val scanBudget = BleScanBudget()

private suspend fun awaitScanStart() {
  while (true) {
    currentCoroutineContext().ensureActive()
    val wait = scanBudget.reserve(SystemClock.elapsedRealtime())
    if (wait == 0L) return
    delay(wait)
  }
}

data class DiscoveredBlePeer(
  val address: String,
  val rawAdvertisementData: ByteArray,
  val deviceName: String?,
  val serviceData: ByteArray? = null,
  val manufacturerData: ByteArray? = null,
  val rssi: Int? = null,
  val connectable: Boolean? = null,
) {
  override fun equals(other: Any?): Boolean = other is DiscoveredBlePeer &&
    address == other.address && deviceName == other.deviceName && connectable == other.connectable &&
    serviceData.contentEquals(other.serviceData) && manufacturerData.contentEquals(other.manufacturerData) &&
    rawAdvertisementData.contentEquals(other.rawAdvertisementData)

  override fun hashCode(): Int = 31 * address.hashCode() + rawAdvertisementData.contentHashCode()
}

class BleReceiverScanner(context: Context, private val profile: BleProfileConfig = BleProfileConfig()) {
  private val manager = context.applicationContext.getSystemService(BluetoothManager::class.java)

  @SuppressLint("MissingPermission")
  suspend fun discover(
    timeoutMillis: Long = 20_000L,
    settleAfterFirstMillis: Long = 600L,
    onUpdate: (List<DiscoveredBlePeer>) -> Unit = {},
  ): List<DiscoveredBlePeer> {
    val scanner = manager?.adapter?.bluetoothLeScanner ?: error("Bluetooth is disabled")
    val found = ConcurrentHashMap<String, DiscoveredBlePeer>()
    val changed = Channel<Unit>(Channel.CONFLATED)
    val callback = object : ScanCallback() {
      private fun accept(result: ScanResult) {
        val sender = result.toPeer() ?: return
        var contentChanged = false
        found.compute(sender.address) { _, previous ->
          val merged = previous?.let { mergeDiscoveredBlePeer(it, sender) } ?: sender
          contentChanged = previous != merged
          merged
        }
        if (contentChanged) changed.trySend(Unit)
      }

      override fun onScanResult(callbackType: Int, result: ScanResult) {
        accept(result)
      }
      override fun onBatchScanResults(results: MutableList<ScanResult>) {
        results.forEach(::accept)
      }
      override fun onScanFailed(errorCode: Int) {
        scanBudget.failed(errorCode, SystemClock.elapsedRealtime())
        changed.close(IllegalStateException("BLE scan failed: $errorCode"))
      }
    }
    val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
    // Do application-level filtering. Some Android BLE controllers do not
    // merge scan responses when hardware ScanFilter entries are present.
    val deadline = System.nanoTime() + timeoutMillis.coerceIn(1_000L, 60_000L) * 1_000_000L
    withTimeoutOrNull(timeoutMillis.coerceIn(1_000L, 60_000L)) { awaitScanStart() }
      ?: return emptyList<DiscoveredBlePeer>().also(onUpdate)
    scanner.startScan(null, settings, callback)
    try {
      while (true) {
        val remainingMillis = ((deadline - System.nanoTime()).coerceAtLeast(0L) / 1_000_000L)
        if (remainingMillis <= 0L) break
        val waitMillis = if (found.isEmpty()) {
          remainingMillis
        } else {
          minOf(
            remainingMillis,
            settleAfterFirstMillis.coerceIn(150L, 2_000L),
          )
        }
        val received = withTimeoutOrNull(waitMillis.coerceAtLeast(1L)) { changed.receiveCatching() }
          ?: break
        received.getOrThrow()
        onUpdate(found.values.sortedBy { it.deviceName })
      }
    } finally {
      runCatching { scanner.stopScan(callback) }
      changed.close()
    }
    return found.values.sortedBy { it.deviceName }.also(onUpdate)
  }

  /** Stops the radio scan as soon as a usable sender is observed. */
  @SuppressLint("MissingPermission")
  suspend fun discoverFirst(
    timeoutMillis: Long = 20_000L,
    matches: (DiscoveredBlePeer) -> Boolean = { true },
  ): DiscoveredBlePeer? {
    val scanner = manager?.adapter?.bluetoothLeScanner ?: error("Bluetooth is disabled")
    val found = CompletableDeferred<DiscoveredBlePeer>()
    val callback = object : ScanCallback() {
      private fun accept(result: ScanResult) {
        result.toPeer()?.takeIf(matches)?.let { found.complete(it) }
      }

      override fun onScanResult(callbackType: Int, result: ScanResult) = accept(result)
      override fun onBatchScanResults(results: MutableList<ScanResult>) = results.forEach(::accept)
      override fun onScanFailed(errorCode: Int) {
        scanBudget.failed(errorCode, SystemClock.elapsedRealtime())
        found.completeExceptionally(IllegalStateException("BLE scan failed: $errorCode"))
      }
    }
    val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
    return withTimeoutOrNull(timeoutMillis.coerceIn(1_000L, 60_000L)) {
      awaitScanStart()
      scanner.startScan(null, settings, callback)
      try {
        found.await()
      } finally {
        runCatching { scanner.stopScan(callback) }
      }
    }
  }

  /** Continuous discovery owned by a single caller; cancellation removes this callback. */
  @SuppressLint("MissingPermission")
  internal suspend fun scan(
    dynamic: Boolean,
    onStarted: () -> Unit,
    onPeer: (DiscoveredBlePeer, UUID?) -> Unit,
    onStopFailure: (Throwable) -> Unit,
  ) {
    val adapter = manager?.adapter ?: throw BleUnsupportedException("Bluetooth is unavailable")
    val scanner = adapter.bluetoothLeScanner ?: throw BleUnavailableException("BLE scanner is unavailable")
    val failed = CompletableDeferred<Unit>()
    val callback = object : ScanCallback() {
      override fun onScanResult(callbackType: Int, result: ScanResult) {
        if (failed.isCompleted) return
        try {
          if (dynamic) {
            val record = result.scanRecord ?: return
            val advertised = record.serviceUuids.orEmpty() + record.serviceData.orEmpty().keys
            val choices = advertised.mapNotNull { service ->
              DynamicBleHint.fromUuid(service.uuid)?.let { service.uuid to it }
            }.distinctBy { it.first }
            val (service, hint) = choices.singleOrNull() ?: return
            val name = record.getServiceData(ParcelUuid(service))?.takeIf { it.size in 1..48 }
            onPeer(DiscoveredBlePeer(result.device.address, hint, null, hint, name,
              rssi = result.rssi, connectable = result.isConnectable), service)
          } else {
            result.toPeer()?.let { onPeer(it, null) }
          }
        } catch (failure: Exception) {
          failed.completeExceptionally(failure)
        }
      }

      override fun onBatchScanResults(results: MutableList<ScanResult>) {
        results.forEach { onScanResult(0, it) }
      }

      override fun onScanFailed(errorCode: Int) {
        scanBudget.failed(errorCode, SystemClock.elapsedRealtime())
        failed.completeExceptionally(BleLinkException("BLE scan failed: $errorCode"))
      }
    }
    val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
    awaitScanStart()
    try {
      scanner.startScan(null, settings, callback)
      if (!failed.isCompleted) onStarted()
      failed.await()
    } finally {
      failed.cancel()
      runCatching { scanner.stopScan(callback) }.onFailure(onStopFailure)
    }
  }

  @SuppressLint("MissingPermission")
  private fun ScanResult.toPeer(): DiscoveredBlePeer? {
    val record = scanRecord ?: return null
    val service = ParcelUuid(profile.serviceUuid)
    val serviceData = record.getServiceData(service)?.takeIf { it.size <= 512 }
    if (record.serviceUuids?.contains(service) != true && serviceData == null) return null
    val manufacturer = record.manufacturerSpecificData?.let { if (it.size() == 0) null else it.valueAt(0) }
      ?.takeIf { it.size <= 512 }
    val raw = manufacturer ?: serviceData
    return DiscoveredBlePeer(device.address, raw ?: byteArrayOf(), record.deviceName,
      serviceData, manufacturer, rssi, isConnectable)
  }
}

internal fun mergeDiscoveredBlePeer(previous: DiscoveredBlePeer, update: DiscoveredBlePeer): DiscoveredBlePeer =
  update.copy(
    rawAdvertisementData = update.rawAdvertisementData.takeIf { it.isNotEmpty() } ?: previous.rawAdvertisementData,
    deviceName = update.deviceName ?: previous.deviceName,
    serviceData = update.serviceData ?: previous.serviceData,
    manufacturerData = update.manufacturerData ?: previous.manufacturerData,
  )
