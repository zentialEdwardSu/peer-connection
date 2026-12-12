package com.betterhv.peer.android

import android.content.Context
import java.io.File
import java.util.concurrent.atomic.AtomicLong

/** Debug BLE bootstrap central. Opens a fresh GATT link for every round. */
class AndroidBleBootstrapDiagnostic private constructor(handle: Long, private val filesDirectory: File) :
  AndroidHandle(handle) {
  enum class Mode(internal val argument: String) { PAIR("pair"), RESUME("resume") }
  enum class Mtu(internal val argument: Int) { NEGOTIATED(0), FORCE_23(23), CAP_247(247) }

  private val generations = AtomicLong()

  /** Runs up to [rounds] rounds, reporting progress on the caller's coroutine context. */
  suspend fun run(mode: Mode, mtu: Mtu, rounds: Int, onProgress: (String) -> Unit) {
    require(rounds in 1..30) { "BLE bootstrap rounds must be in 1..30" }
    val generation = generations.getAndAdd(rounds.toLong()) + 1
    runBleDiagnosticProgress(rounds, "BLE bootstrap", ::close, onProgress) { progress ->
      NativeBridge.bleBootstrapCentral(
        liveHandle(), generation, mode.argument, mtu.argument, rounds, filesDirectory.absolutePath, progress,
      )
    }
  }

  companion object {
    fun open(context: Context): AndroidBleBootstrapDiagnostic {
      val app = context.applicationContext
      return openPlatform(AndroidBleOnlyPlatform(app, unsubscribeOnDisconnect = true), app.filesDir)
    }

    internal fun openPlatform(platform: AutoCloseable, filesDirectory: File): AndroidBleBootstrapDiagnostic =
      AndroidBleBootstrapDiagnostic(openBleDiagnosticHandle(platform), filesDirectory)
  }
}
