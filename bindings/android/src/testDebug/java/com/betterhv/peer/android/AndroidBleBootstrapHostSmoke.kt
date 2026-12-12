package com.betterhv.peer.android

import java.io.File
import java.util.function.BooleanSupplier
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** Exercises coroutine cancellation using the debug API and real desktop JNI library. */
object AndroidBleBootstrapHostSmoke {
  @JvmStatic
  fun verifyCancellation(
    platform: AutoCloseable,
    filesDirectory: File,
    isScanning: BooleanSupplier,
    isClosed: BooleanSupplier,
  ) {
    AndroidBleBootstrapDiagnostic.openPlatform(platform, filesDirectory).use { diagnostic ->
      runBlocking {
        withTimeout(5_000L) {
          val session = launch {
            diagnostic.run(AndroidBleBootstrapDiagnostic.Mode.RESUME, AndroidBleBootstrapDiagnostic.Mtu.CAP_247, 1) {
              error("No progress should be reported while waiting for a candidate")
            }
          }
          while (!isScanning.asBoolean) delay(10)
          session.cancelAndJoin()
          check(isClosed.asBoolean) { "Bootstrap cancellation must close the native handle" }
        }
      }
    }
  }
}
