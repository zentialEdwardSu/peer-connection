package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.TransportCapabilities
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class CommandRouterTest {
  @Test
  fun dispatchesOnlyTheOpeningFrameAndRejectsUnknownTags() = runBlocking {
    val codec = DefaultBinaryWireCodec
    val key = ByteArray(32) { 10 }
    val openings = AtomicInteger()
    val registry = CommandRegistry<BinaryFrame>()
    val command = object : Command<BinaryFrame, Unit, Int> {
      override val openingTag = 64

      override suspend fun call(exchange: Exchange<BinaryFrame>, request: Unit): Int {
        exchange.send(BinaryFrame(openingTag))
        return exchange.request(BinaryFrame(openingTag)).tag
      }

      override suspend fun serve(
        exchange: Exchange<BinaryFrame>,
        firstFrame: BinaryFrame,
        handler: suspend (Unit) -> Int,
      ) {
        assertEquals(openingTag, exchange.receive().tag)
        exchange.send(BinaryFrame(handler(Unit)))
      }
    }
    registry.register(command) { _, _ -> openings.incrementAndGet() + 64 }
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "server"
      override val commands = registry
      override fun capabilities() = TransportCapabilities()
      override fun pairings() = PairingKeyStore { PairingKey("client", key) }
    }
    TransportServer(this, codec, host).use { server ->
      val (left, right) = FakeLink.duplex()
      server.accept(right)
      val client = TransportClient(this, codec, "client", "client")
      client.handshake(left, PairingKey(host.deviceId, key)).use { peer ->
        assertTrue(peer.connection.probe(2_000))
        assertEquals(65, peer.call(command, Unit))
        assertEquals(1, openings.get())
        val rejection = peer.connection.open().use { exchange ->
          runCatching { exchange.request(BinaryFrame(99), 2_000) }.exceptionOrNull()
        }
        assertEquals(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, (rejection as ExchangeException).code)
      }
    }
  }
}
