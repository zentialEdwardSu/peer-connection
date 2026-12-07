package com.betterhv.transport.windows

import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.spi.WirelessAttempt
import com.betterhv.transport.core.spi.WirelessBinding
import com.betterhv.transport.core.spi.WirelessDriver
import com.betterhv.transport.core.spi.WirelessImpact
import com.betterhv.transport.core.spi.registerWireless
import com.betterhv.transport.core.spi.requestWireless
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** [verifiedModes] lists the combinations enabled by the host after hardware validation. */
class WindowsPeerTransport(
  scope: CoroutineScope,
  private val runtime: TransportRuntime,
  adapter: UUID,
  allowUplinkChange: suspend (Int) -> Boolean = { false },
  gcPeer: suspend (String) -> String? = { null },
  pair: suspend (String, Int, String?) -> String? = { _, _, _ -> null },
  verifiedModes: Set<Int> = emptySet(),
) : AutoCloseable {
  private val closed = AtomicBoolean()
  private val driver = WindowsWirelessDriver(
    adapter, if (verifiedModes.isEmpty()) null else JnaWfdApi.load(), allowUplinkChange, gcPeer, pair, verifiedModes,
  )
  private val registration = if (driver.modes != 0) runtime.registerWireless(driver) else null

  init {
    scope.coroutineContext[Job]?.invokeOnCompletion { close() }
  }

  suspend fun request(peer: PeerConnection<*>, mode: Int) {
    if (closed.get()) wfdFailure(11, "Windows wireless provider closed")
    if (!driver.enabled(mode)) wfdFailure(2, "Windows wireless mode unavailable")
    runtime.requestWireless(peer, if (mode == 2) 3 else 2, mode == 2, mode)
  }

  override fun close() {
    if (!closed.compareAndSet(false, true)) return
    registration?.close()
    driver.close()
  }
}

internal class WindowsWirelessDriver(
  private val adapter: UUID,
  private val api: WfdApi?,
  private val allowUplinkChange: suspend (Int) -> Boolean,
  private val gcPeer: suspend (String) -> String?,
  private val pair: suspend (String, Int, String?) -> String?,
  verifiedModes: Set<Int>,
  private val openSession: (WfdApi, UUID) -> WindowsWfdSession = { native, adapter ->
    WindowsWfdSession(native, adapter)
  },
) : WirelessDriver, AutoCloseable {
  private val verified = verifiedModes.toSet().apply { require(all { it in 1..3 }) }
  private val setup = Mutex()
  private val closed = AtomicBoolean()
  private val cleanup = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private var session: WindowsWfdSession? = null
  override val modes: Int = if (api == null) 0 else
    (if (1 in verified || 3 in verified) 4 else 0) or (if (2 in verified) 8 else 0)

  fun enabled(mode: Int): Boolean = api != null && mode in verified

  override suspend fun preflight(attempt: WirelessAttempt): WirelessImpact {
    val mode = attempt.localDriver
    if (!enabled(mode)) wfdFailure(2, "Windows wireless mode unavailable")
    val consent = allowUplinkChange(mode)
    return WirelessImpact(true, !attempt.listen, consent) { consent && !closed.get() }
  }

  override suspend fun prepare(
    attempt: WirelessAttempt,
    remote: InetAddress?,
    ssid: ByteArray?,
    passphrase: ByteArray?,
  ): WirelessBinding {
    val mode = attempt.localDriver
    val generation = attempt.generation
    if (!enabled(mode)) wfdFailure(2, "Windows wireless mode unavailable")
    val target = if (mode == 3) {
      gcPeer(attempt.peerDeviceId)?.takeIf(String::isNotEmpty) ?: wfdFailure(2, "No authorized Wi-Fi Direct endpoint")
    } else null
    val connection = connection(attempt)
    val capabilities = connection.request(WfdKind.QUERY, generation).terminal.number(WfdTag.MODES).toInt()
    if (capabilities and (1 shl (mode - 1)) == 0) wfdFailure(2, "Windows driver does not support selected mode")
    if (target != null) {
      var matched = false
      connection.request(WfdKind.FIND_GC, generation, remaining(attempt)) { event, _ ->
        if (event.kind == WfdKind.FOUND && event.string(WfdTag.AEP) == target) matched = true
      }
      if (!matched) wfdFailure(2, "Selected Wi-Fi Direct endpoint unavailable")
    }
    val fields = remaining(attempt).toMutableMap().apply { put(WfdTag.CONSENT, byteArrayOf(1)) }
    val kind = when (mode) {
      1 -> {
        fields[WfdTag.SSID] = ssid ?: wfdFailure(5, "Missing group SSID")
        fields[WfdTag.PASS] = passphrase ?: wfdFailure(9, "Missing group credentials")
        WfdKind.JOIN_STA
      }
      2 -> WfdKind.START_AP
      else -> {
        fields[WfdTag.AEP] = checkNotNull(target).encodeToByteArray()
        WfdKind.JOIN_GC
      }
    }
    attempt.authorizeSideEffect()
    val result = connection.request(kind, generation, fields) { event, id ->
      if (event.kind != WfdKind.CEREMONY || mode != 3 || event.string(WfdTag.AEP) != target) {
        wfdFailure(9, "Unexpected Wi-Fi Direct pairing identity")
      }
      val ceremony = event.number(WfdTag.PAIR_KIND).toInt()
      val pin = event.fields[WfdTag.PIN]?.decodeToString()
      val answer = withTimeoutOrNull(attempt.remainingMillis) { pair(checkNotNull(target), ceremony, pin) }
      val accepted = answer != null && if (ceremony == 3) {
        answer.length in 4..8 && answer.all { it in '0'..'9' }
      } else answer.isEmpty()
      val reply = mutableMapOf(
        WfdTag.CONSENT to byteArrayOf(if (accepted) 1 else 0),
        WfdTag.TARGET to WfdWire.integer(id, 8),
      )
      if (accepted && ceremony == 3) reply[WfdTag.PIN] = checkNotNull(answer).encodeToByteArray()
      try {
        connection.request(WfdKind.ANSWER, generation, reply)
      } finally {
        reply[WfdTag.PIN]?.fill(0)
      }
    }
    val lease = result.lease ?: wfdFailure(14, "Windows wireless lease missing")
    if (mode == 3 && (remote == null || !remote.address.contentEquals(result.terminal.bytes(WfdTag.REMOTE)))) {
      lease.close()
      wfdFailure(3, "Wi-Fi Direct endpoint differs from authenticated READY")
    }
    return lease
  }

  private fun remaining(attempt: WirelessAttempt): Map<WfdTag, ByteArray> {
    val millis = attempt.remainingMillis
    if (millis <= 0) wfdFailure(6, "Windows wireless deadline elapsed")
    return mapOf(WfdTag.REMAINING to WfdWire.integer(millis.coerceAtMost(60_000)))
  }

  private suspend fun connection(attempt: WirelessAttempt): WindowsWfdSession = setup.withLock {
    if (closed.get()) wfdFailure(11, "Windows wireless driver closed")
    session?.let {
      it.recover(attempt.generation, attempt.remainingMillis, attempt::authorizeSideEffect)
      return@withLock it
    }
    val native = api ?: wfdFailure(2, "Windows wireless ABI unavailable")
    val opened = withContext(Dispatchers.IO + NonCancellable) { openSession(native, adapter) }
    try {
      opened.recover(attempt.generation, attempt.remainingMillis, attempt::authorizeSideEffect)
      session = opened
      opened
    } catch (failure: Throwable) {
      withContext(Dispatchers.IO + NonCancellable) { runCatching { opened.close() } }
      throw failure
    }
  }

  override fun close() {
    if (!closed.compareAndSet(false, true)) return
    cleanup.launch {
      try {
        setup.withLock {
          session?.close()
          session = null
        }
      } finally {
        cleanup.cancel()
      }
    }
  }
}
