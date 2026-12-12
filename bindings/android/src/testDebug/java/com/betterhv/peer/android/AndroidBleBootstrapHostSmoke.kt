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

  @JvmStatic
  fun verifyPeripheralCancellation(platform: AutoCloseable, filesDirectory: File, isClosed: BooleanSupplier) {
    AndroidBleBootstrapDiagnostic.openPlatform(platform, filesDirectory, AndroidBleRole.PERIPHERAL).use { diagnostic ->
      runBlocking {
        withTimeout(5_000L) {
          val lines = mutableListOf<String>()
          val session = launch {
            diagnostic.run(AndroidBleBootstrapDiagnostic.Mode.RESUME, AndroidBleBootstrapDiagnostic.Mtu.CAP_247, 2,
              lines::add)
          }
          while (lines.isEmpty()) delay(10)
          check(lines.single().startsWith("advertising=Ready mode=resume rounds=2 "))
          session.cancelAndJoin()
          check(isClosed.asBoolean) { "Bootstrap peripheral cancellation must close the native handle" }
        }
      }
    }
  }
}
