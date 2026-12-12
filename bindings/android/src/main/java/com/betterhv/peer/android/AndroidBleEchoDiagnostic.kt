package com.betterhv.peer.android

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * GATT echo diagnostic for central and peripheral roles. Run one operation at a time.
 */
class AndroidBleEchoDiagnostic private constructor(handle: Long) : AndroidHandle(handle) {
  private val random = SecureRandom()
  private val generations = AtomicLong()

  /** Scans, subscribes, verifies and acknowledges a random challenge, then disconnects. */
  suspend fun round(forceMtu23: Boolean): String {
    val generation = generations.incrementAndGet()
    val challenge = ByteArray(196).also(random::nextBytes)
    return io { NativeBridge.bleEchoRound(it, generation, forceMtu23, challenge) }
  }

  /**
   * Advertises and answers up to [rounds] central echo rounds (1–30) in one session.
   * Calls [onProgress] in order on the caller's coroutine context. Cancellation closes this diagnostic.
   */
  suspend fun runPeripheral(forceMtu23: Boolean, rounds: Int, onProgress: (String) -> Unit) {
    require(rounds in 1..30) { "BLE echo rounds must be in 1..30" }
    val generation = generations.incrementAndGet()
    runBleDiagnosticProgress(rounds, "BLE echo", ::close, onProgress) { progress ->
      NativeBridge.bleEchoPeripheral(liveHandle(), generation, forceMtu23, rounds, progress)
    }
  }

  /** Opens only BLE resources. */
  companion object {
    fun open(context: Context): AndroidBleEchoDiagnostic =
      openPlatform(AndroidBleOnlyPlatform(context.applicationContext))

    internal fun openPlatform(platform: AutoCloseable): AndroidBleEchoDiagnostic =
      AndroidBleEchoDiagnostic(openBleDiagnosticHandle(platform))
  }
}

internal fun openBleDiagnosticHandle(platform: AutoCloseable): Long = try {
  NativeBridge.openBle(platform, platform is AndroidBleOnlyPlatform && platform.awaitRadioStop)
} catch (failure: Throwable) {
  platform.close()
  throw failure
}

internal suspend fun runBleDiagnosticProgress(
  rounds: Int,
  diagnostic: String,
  close: () -> Unit,
  onProgress: (String) -> Unit,
  operation: ((String) -> Unit) -> Unit,
) {
  try {
    coroutineScope {
      // Buffer the bounded session's progress without blocking the native callback.
      val progress = Channel<String>(rounds * 4 + 4)
      launch(Dispatchers.IO) {
        try {
          suspendCancellableCoroutine<Unit> { continuation ->
            continuation.invokeOnCancellation { close() }
            if (continuation.isActive) {
              try {
                operation { line ->
                  if (continuation.isActive && progress.trySend(line).isFailure) {
                    progress.close(IllegalStateException("$diagnostic progress buffer overflow"))
                  }
                }
              } catch (failure: Throwable) {
                continuation.resumeWithException(failure)
                return@suspendCancellableCoroutine
              }
              continuation.resume(Unit)
            }
          }
          progress.close()
        } catch (failure: Throwable) {
          progress.close(failure)
        }
      }
      for (line in progress) {
        ensureActive()
        onProgress(line)
      }
    }
  } catch (cancelled: CancellationException) {
    close()
    throw cancelled
  }
}

/** JNI calls this adapter directly for the diagnostic's BLE-only handle. */
internal class AndroidBleOnlyPlatform(
  context: Context,
  unsubscribeOnDisconnect: Boolean = false,
  private val protection: AndroidIdentityProtection? = null,
  internal val awaitRadioStop: Boolean = false,
) : AutoCloseable {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val ble = AndroidBleController(context, scope, unsubscribeOnDisconnect, awaitRadioStop)

  fun bleStart(handle: Long, generation: Long, role: Int, hint: ByteArray?) =
    ble.start(handle, generation, AndroidBleRole.entries[role], hint)

  fun bleConnect(generation: Long, candidate: Long) = ble.connect(generation, candidate)
  fun bleWrite(generation: Long, link: Long, data: ByteArray) = ble.write(generation, link, data)
  fun bleDisconnect(generation: Long, link: Long) = ble.disconnect(generation, link)
  fun bleStop(generation: Long) = ble.stop(generation)
  fun protect(data: ByteArray): ByteArray = checkNotNull(protection).protect(data)
  fun unprotect(data: ByteArray): ByteArray = checkNotNull(protection).unprotect(data)

  override fun close() {
    ble.close()
    scope.cancel()
  }
}
