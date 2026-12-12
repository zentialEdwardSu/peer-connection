package com.betterhv.peer.android

import android.content.Context
import java.io.File
import java.util.concurrent.atomic.AtomicLong

/** Debug BLE bootstrap. Each round uses a fresh GATT link. */
class AndroidBleBootstrapDiagnostic private constructor(
  handle: Long,
  private val filesDirectory: File,
  private val role: AndroidBleRole,
) : AndroidHandle(handle) {
  enum class Mode(internal val argument: String) { PAIR("pair"), RESUME("resume") }
  enum class Mtu(internal val argument: Int) { NEGOTIATED(0), FORCE_23(23), CAP_247(247) }

  private val generations = AtomicLong()

  /** Runs up to [rounds] rounds, reporting progress on the caller's coroutine context. */
  suspend fun run(mode: Mode, mtu: Mtu, rounds: Int, onProgress: (String) -> Unit) {
    require(rounds in 1..30) { "BLE bootstrap rounds must be in 1..30" }
    val generation = generations.getAndAdd(if (role == AndroidBleRole.CENTRAL) rounds.toLong() else 1L) + 1
    runBleDiagnosticProgress(rounds, "BLE bootstrap", ::close, onProgress) { progress ->
      val handle = liveHandle()
      val path = filesDirectory.absolutePath
      when (role) {
        AndroidBleRole.CENTRAL -> NativeBridge.bleBootstrapCentral(
          handle, generation, mode.argument, mtu.argument, rounds, path, progress,
        )
        AndroidBleRole.PERIPHERAL -> NativeBridge.bleBootstrapPeripheral(
          handle, generation, mode.argument, mtu.argument, rounds, path, progress,
        )
      }
    }
  }

  companion object {
    @JvmOverloads
    fun open(context: Context, role: AndroidBleRole = AndroidBleRole.CENTRAL): AndroidBleBootstrapDiagnostic {
      val app = context.applicationContext
      val platform = AndroidBleOnlyPlatform(app, unsubscribeOnDisconnect = role == AndroidBleRole.CENTRAL)
      return openPlatform(platform, app.filesDir, role)
    }

    internal fun openPlatform(
      platform: AutoCloseable,
      filesDirectory: File,
      role: AndroidBleRole = AndroidBleRole.CENTRAL,
    ): AndroidBleBootstrapDiagnostic = AndroidBleBootstrapDiagnostic(openBleDiagnosticHandle(platform), filesDirectory, role)
  }
}
