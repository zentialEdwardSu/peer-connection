package com.betterhv.transport.android

import android.os.SystemClock
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

class ScanGate(private val scanner: BleReceiverScanner) {
  private val mutex = Mutex()
  private var lastStart = 0L

  suspend fun find(timeoutMillis: Long, matches: (DiscoveredBlePeer) -> Boolean): DiscoveredBlePeer? =
    mutex.withLock {
      val wait = lastStart + MIN_SPACING_MILLIS - SystemClock.elapsedRealtime()
      if (wait > 0) delay(wait)
      lastStart = SystemClock.elapsedRealtime()
      scanner.discoverFirst(timeoutMillis, matches)
    }

  suspend fun discover(timeoutMillis: Long, onUpdate: (List<DiscoveredBlePeer>) -> Unit = {}): List<DiscoveredBlePeer> =
    mutex.withLock {
      val wait = lastStart + MIN_SPACING_MILLIS - SystemClock.elapsedRealtime()
      if (wait > 0) delay(wait)
      lastStart = SystemClock.elapsedRealtime()
      scanner.discover(timeoutMillis, onUpdate = onUpdate)
    }

  private companion object {
    const val MIN_SPACING_MILLIS = 6_500L
  }
}
