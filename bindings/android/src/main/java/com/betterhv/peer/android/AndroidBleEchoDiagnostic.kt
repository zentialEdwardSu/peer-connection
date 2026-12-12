package com.betterhv.peer.android

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicLong

/**
 * Central-side GATT echo diagnostic. Each round scans, subscribes, verifies a random challenge,
 * acknowledges the echo and disconnects. Call one round at a time.
 */
class AndroidBleEchoDiagnostic private constructor(handle: Long) : AndroidHandle(handle) {
  private val random = SecureRandom()
  private val generations = AtomicLong()

  suspend fun round(forceMtu23: Boolean): String {
    val generation = generations.incrementAndGet()
    val challenge = ByteArray(196).also(random::nextBytes)
    return io { NativeBridge.bleEchoRound(it, generation, forceMtu23, challenge) }
  }

  /** Opens only BLE resources. */
  companion object {
    fun open(context: Context): AndroidBleEchoDiagnostic {
      val platform = AndroidBleOnlyPlatform(context.applicationContext)
      return try {
        AndroidBleEchoDiagnostic(NativeBridge.openBle(platform))
      } catch (failure: Throwable) {
        platform.close()
        throw failure
      }
    }
  }
}

/** JNI calls this adapter directly for the diagnostic's BLE-only handle. */
internal class AndroidBleOnlyPlatform(context: Context) : AutoCloseable {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val ble = AndroidBleController(context, scope)

  fun bleStart(handle: Long, generation: Long, role: Int, hint: ByteArray?) =
    ble.start(handle, generation, AndroidBleRole.entries[role], hint)

  fun bleConnect(generation: Long, candidate: Long) = ble.connect(generation, candidate)
  fun bleWrite(generation: Long, link: Long, data: ByteArray) = ble.write(generation, link, data)
  fun bleDisconnect(generation: Long, link: Long) = ble.disconnect(generation, link)
  fun bleStop(generation: Long) = ble.stop(generation)

  override fun close() {
    ble.close()
    scope.cancel()
  }
}
