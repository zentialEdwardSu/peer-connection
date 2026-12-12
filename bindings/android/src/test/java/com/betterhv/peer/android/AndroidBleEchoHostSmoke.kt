package com.betterhv.peer.android

import java.util.function.BooleanSupplier
import java.util.function.Consumer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** Exercises the suspending peripheral API against the desktop JNI library. */
object AndroidBleEchoHostSmoke {
  private const val CHECK_TIMEOUT = 5_000L

  @JvmStatic
  fun runPeripheral(platform: AutoCloseable, forced: Boolean, rounds: Int, progress: Consumer<String>) {
    AndroidBleEchoDiagnostic.openPlatform(platform).use { diagnostic ->
      val caller = Thread.currentThread()
      runBlocking {
        withTimeout(CHECK_TIMEOUT) {
          diagnostic.runPeripheral(forced, rounds) { line ->
            check(Thread.currentThread() === caller) { "Progress must run on the caller's dispatcher" }
            progress.accept(line)
          }
        }
      }
    }
  }

  @JvmStatic
  fun verifyCancellation(platform: AutoCloseable, isClosed: BooleanSupplier) {
    AndroidBleEchoDiagnostic.openPlatform(platform).use { diagnostic ->
      runBlocking {
        withTimeout(CHECK_TIMEOUT) {
          val ready = CompletableDeferred<Unit>()
          var stopping = false
          val session = launch {
            diagnostic.runPeripheral(false, 1) { line ->
              check(!stopping) { "Progress arrived after cancellation" }
              if (line.startsWith("advertising=Ready ")) ready.complete(Unit)
            }
          }
          ready.await()
          check(session.isActive) { "Peripheral exited before a central connected" }
          stopping = true
          session.cancelAndJoin()
          check(isClosed.asBoolean) { "Cancellation must close the native BLE handle" }
          val failure = runCatching { diagnostic.round(false) }.exceptionOrNull()
          check(failure is IllegalStateException) { "Expected a closed diagnostic, got $failure" }
        }
      }
    }
  }
}
