package com.betterhv.transport.windows

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.session.CommandRegistry
import com.betterhv.transport.core.session.PairingKey
import com.betterhv.transport.core.session.PairingKeyStore
import com.betterhv.transport.core.session.TransportHost
import com.betterhv.transport.core.spi.WirelessAttempt
import com.betterhv.transport.core.spi.WirelessBinding
import com.betterhv.transport.core.spi.WirelessDriver
import com.betterhv.transport.core.spi.WirelessImpact
import com.betterhv.transport.core.spi.bleControlLink
import com.betterhv.transport.core.spi.registerWireless
import com.betterhv.transport.core.spi.requestWireless
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.TransportCapabilities
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class WindowsWirelessUpgradeTest {
  @Test
  fun allWindowsModesPreserveTheAuthenticatedHandshakeAndUseRealLoopbackSockets() = runBlocking {
    for (mode in 1..3) exercise(mode, accepted = true)
  }

  @Test
  fun rejectedGcCeremonyDoesNotFallBackToSta() = runBlocking {
    exercise(3, accepted = false)
  }

  @Test
  fun delayedPairCleanupBlocksNewOperationsOnTheSameDriver() = runBlocking {
    exercise(3, accepted = false, retryCleanup = true)
  }

  private suspend fun CoroutineScope.exercise(
    mode: Int,
    accepted: Boolean,
    retryCleanup: Boolean = false,
  ) = withTimeout(8000) {
    val windows = TransportRuntime(TransportConfig(), "windows-test", "binary")
    val remote = TransportRuntime(TransportConfig(), "windows-test", "binary")
    val api = ScriptedApi(retryCleanup)
    val pairAllowed = AtomicBoolean(accepted)
    val driver = WindowsWirelessDriver(
      adapter, api, { true }, { aep },
      { identity, ceremony, pin ->
        assertEquals(aep, identity)
        assertEquals(2, ceremony)
        assertEquals("123456", pin)
        if (pairAllowed.get()) "" else null
      },
      setOf(mode),
    ) { native, id -> WindowsWfdSession(native, id) { address, index -> address == loopback && index == 11 } }
    val hostDriver = object : WirelessDriver {
      override val modes = if (mode == 2) 16 else 2
      override suspend fun preflight(attempt: WirelessAttempt) = WirelessImpact(false, true, true)

      override suspend fun prepare(
        attempt: WirelessAttempt, remote: InetAddress?, ssid: ByteArray?, passphrase: ByteArray?,
      ): WirelessBinding {
        attempt.authorizeSideEffect()
        return LoopbackLease(mode != 2)
      }
    }
    val codec = DefaultBinaryWireCodec
    val key = ByteArray(32) { 23 }
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "remote"
      override val commands = CommandRegistry<BinaryFrame>()
      override fun capabilities() = TransportCapabilities(maxStreams = 4)
      override fun pairings() = PairingKeyStore { PairingKey("windows", key) }
    }
    driver.use {
      windows.registerWireless(driver).use {
        remote.registerWireless(hostDriver).use {
          remote.newServer(this, codec, host).use { server ->
            val (left, right) = FakeLink.duplex()
            server.accept(bleControlLink(right))
            windows.newClient(this, codec, "windows", "M2 test").handshake(
              bleControlLink(left), PairingKey("remote", key),
            ).use { peer ->
              server.connected.first { it.containsKey("windows") }
              val result = runCatching {
                windows.requestWireless(peer.connection, if (mode == 2) 3 else 2, mode == 2, mode)
              }
              if (accepted) {
                result.getOrThrow()
                peer.connection.links.first { it == listOf("p2p") }
              } else {
                val error = result.exceptionOrNull() as TransportException
                assertEquals(TransportErrorCode.ERROR_CONNECTION_REFUSED, error.code)
              }
              assertEquals(1, api.recovered.get())
              assertEquals(1, api.operations.get())
              if (retryCleanup) {
                val blocked = runCatching { windows.requestWireless(peer.connection, 2, false, 3) }
                assertEquals(TransportErrorCode.ERROR_BUSY, (blocked.exceptionOrNull() as TransportException).code)
                assertEquals(1, api.operations.get())
                assertEquals(null, api.unpaired)
                api.pairingSettled = true
                pairAllowed.set(true)
                windows.requestWireless(peer.connection, 2, false, 3)
                peer.connection.links.first { it == listOf("p2p") }
                assertEquals(aep, api.unpaired)
                assertEquals(2, api.operations.get())
              }
              peer.connection.open().use { exchange ->
                assertTrue(codec.isPing(exchange.request(codec.pingFrame(1))))
              }
            }
          }
        }
      }
    }
  }

  private class LoopbackLease(listen: Boolean) : WirelessBinding {
    override val localAddress = loopback
    override val ssid = if (listen) group.copyOf() else null
    override val passphrase = if (listen) password.copyOf() else null
    override val isLost = false
    override val lost = MutableSharedFlow<Unit>(replay = 1)
    override fun newBoundSocket() = Socket().apply { bind(InetSocketAddress(loopback, 0)) }
    override fun newBoundListener() = ServerSocket(0, 4, loopback)
    override fun close() = Unit
  }

  private class ScriptedApi(private val holdCleanup: Boolean) : WfdApi {
    @Volatile var pairingSettled = false
    @Volatile var unpaired: String? = null
    private var ownedAep: String? = null
    val recovered = AtomicInteger()
    val operations = AtomicInteger()
    private val events = LinkedBlockingQueue<ByteArray>()
    private var pairing: WfdFrame? = null

    override fun open(adapter: UUID): Long = 1

    override fun submit(context: Long, frame: ByteArray) {
      val request = WfdWire.decode(frame)
      when (request.kind) {
        WfdKind.RECOVER -> {
          if (ownedAep != null && !pairingSettled) {
            reply(request, WfdKind.FAILED, status = 12)
          } else {
            ownedAep?.let { unpaired = it }
            ownedAep = null
            recovered.incrementAndGet()
            reply(request, WfdKind.DONE)
          }
        }
        WfdKind.QUERY -> reply(request, WfdKind.CAPS, fields = mapOf(WfdTag.MODES to WfdWire.integer(7)))
        WfdKind.FIND_GC -> {
          reply(request, WfdKind.FOUND, fields = mapOf(WfdTag.AEP to "different-id".encodeToByteArray()))
          reply(request, WfdKind.FOUND, fields = mapOf(WfdTag.AEP to aep.encodeToByteArray()))
          reply(request, WfdKind.SCAN_END)
        }
        WfdKind.JOIN_STA, WfdKind.START_AP -> up(request)
        WfdKind.JOIN_GC -> {
          assertEquals(aep, request.string(WfdTag.AEP))
          pairing = request
          reply(request, WfdKind.CEREMONY, fields = mapOf(
            WfdTag.AEP to aep.encodeToByteArray(), WfdTag.PAIR_KIND to byteArrayOf(2),
            WfdTag.PIN to "123456".encodeToByteArray(),
          ))
        }
        WfdKind.ANSWER -> {
          val join = checkNotNull(pairing)
          assertEquals(join.requestId, request.number(WfdTag.TARGET))
          reply(request, WfdKind.DONE)
          if (request.number(WfdTag.CONSENT) == 1L) up(join) else {
            operations.incrementAndGet()
            if (holdCleanup) ownedAep = join.string(WfdTag.AEP)
            reply(join, WfdKind.FAILED, status = 7)
          }
        }
        WfdKind.RELEASE, WfdKind.CANCEL -> reply(request, WfdKind.DONE)
        else -> error("Unexpected request from wireless provider")
      }
    }

    private fun up(request: WfdFrame) {
      operations.incrementAndGet()
      val fields = linkedMapOf(
        WfdTag.GUID to WfdWire.guid(adapter), WfdTag.LUID to WfdWire.integer(7, 8),
        WfdTag.IF_INDEX to WfdWire.integer(11), WfdTag.LOCAL to loopback.address,
      )
      if (request.kind == WfdKind.START_AP) {
        fields[WfdTag.SSID] = group
        fields[WfdTag.PASS] = password
      }
      if (request.kind == WfdKind.JOIN_GC) fields[WfdTag.REMOTE] = loopback.address
      reply(request, WfdKind.UP, fields, lease = request.requestId)
    }

    private fun reply(
      request: WfdFrame,
      kind: WfdKind,
      fields: Map<WfdTag, ByteArray> = emptyMap(),
      lease: Long = request.leaseId,
      status: Int = 0,
    ) {
      events.add(WfdWire.encode(WfdFrame(kind, request.requestId, request.generation, lease, status, fields)))
    }

    override fun poll(context: Long, timeoutMs: Int): ByteArray? =
      events.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
    override fun close(context: Long) = Unit
  }

  private companion object {
    val adapter = UUID.fromString("01234567-89ab-cdef-fedc-9876543210ba")
    const val aep = "test-association-endpoint"
    val loopback: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    val group = "test-group".encodeToByteArray()
    val password = "test-password".encodeToByteArray()
  }
}
