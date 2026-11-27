package com.betterhv.transport.android

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap

data class DiscoveredBlePeer(val address: String, val rawAdvertisementData: ByteArray, val deviceName: String?) {
  override fun equals(other: Any?): Boolean = other is DiscoveredBlePeer &&
    address == other.address && deviceName == other.deviceName &&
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
    val scanner = manager.adapter?.bluetoothLeScanner ?: error("Bluetooth is disabled")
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
        changed.close(IllegalStateException("BLE scan failed: $errorCode"))
      }
    }
    val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
    // Do application-level filtering. Some Android BLE controllers do not
    // merge scan responses when hardware ScanFilter entries are present.
    scanner.startScan(null, settings, callback)
    val deadline = System.nanoTime() + timeoutMillis.coerceIn(1_000L, 60_000L) * 1_000_000L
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
      scanner.stopScan(callback)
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
    val scanner = manager.adapter?.bluetoothLeScanner ?: error("Bluetooth is disabled")
    val found = CompletableDeferred<DiscoveredBlePeer>()
    val callback = object : ScanCallback() {
      private fun accept(result: ScanResult) {
        result.toPeer()?.takeIf(matches)?.let { found.complete(it) }
      }

      override fun onScanResult(callbackType: Int, result: ScanResult) = accept(result)
      override fun onBatchScanResults(results: MutableList<ScanResult>) = results.forEach(::accept)
      override fun onScanFailed(errorCode: Int) {
        found.completeExceptionally(IllegalStateException("BLE scan failed: $errorCode"))
      }
    }
    val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
    scanner.startScan(null, settings, callback)
    return try {
      withTimeoutOrNull(timeoutMillis.coerceIn(1_000L, 60_000L)) { found.await() }
    } finally {
      scanner.stopScan(callback)
    }
  }

  @SuppressLint("MissingPermission")
  private fun ScanResult.toPeer(): DiscoveredBlePeer? {
    val record = scanRecord ?: return null
    val service = ParcelUuid(profile.serviceUuid)
    val serviceData = record.getServiceData(service)
    if (record.serviceUuids?.contains(service) != true && serviceData == null) return null
    val raw = record.getManufacturerSpecificData(profile.manufacturerId) ?: serviceData
    return DiscoveredBlePeer(device.address, raw ?: byteArrayOf(), record.deviceName)
  }
}

internal fun mergeDiscoveredBlePeer(previous: DiscoveredBlePeer, update: DiscoveredBlePeer): DiscoveredBlePeer =
  update.copy(
    rawAdvertisementData = update.rawAdvertisementData.takeIf { it.isNotEmpty() } ?: previous.rawAdvertisementData,
    deviceName = update.deviceName ?: previous.deviceName,
  )
