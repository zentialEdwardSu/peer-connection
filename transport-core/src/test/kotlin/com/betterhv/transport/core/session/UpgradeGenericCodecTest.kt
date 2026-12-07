package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.spi.DEFAULT_QUIC_ALPN
import com.betterhv.transport.core.spi.QuicTlsResult
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.DiscoveryData
import com.betterhv.transport.core.wire.HelloData
import com.betterhv.transport.core.wire.PairingData
import com.betterhv.transport.core.wire.PairingMessage
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.TransportEndpoint
import com.betterhv.transport.core.wire.WireCodec
import com.betterhv.transport.core.wire.WireError
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicInteger

class UpgradeGenericCodecTest {
  @Test
  fun a5ConcurrentIndependentCodecsAndIsolatedProfiles() = runBlocking {
    val first = async { exercise(NumberCodec(), 7, "s1", "number") }
    val second = async { exercise(TextCodec(), "温度", "s2", "text") }
    first.await()
    second.await()
  }

  @Test
  fun sameContractsThroughRuntimeFactoriesWithNativeStreamLayout() = runBlocking {
    val first = async { exercise(NumberCodec(), 7, "s1", "number", quic = true) }
    val second = async { exercise(TextCodec(), "温度", "s2", "text", quic = true) }
    first.await()
    second.await()
  }

  private suspend fun <F : Any, V : Any> CoroutineScope.exercise(
    codec: TestCodec<F, V>,
    value: V,
    service: String,
    encoding: String,
    quic: Boolean = false,
  ) {
    val registry = CommandRegistry<F>()
    val request = codec.baseTag + 1
    val command = unaryCommand(
      request, { data: V -> codec.frame(request, data) }, codec::value,
      { data: V -> codec.frame(request + 1, data) }, codec::value,
    )
    val notice = object : Notification<F, V> {
      override val tag = request + 2
      override fun encode(value: V) = codec.frame(tag, value)
      override fun decode(frame: F) = codec.value(frame)
    }
    val received = CompletableDeferred<V>()
    registry.register(command) { _, data -> data }
    registry.subscribe(notice) { _, data -> received.complete(data) }
    registry.handlePipe("echo") { _, pipe ->
      pipe.write(checkNotNull(pipe.read()))
      assertNull(pipe.read())
      pipe.closeWrite()
    }
    val config = TransportConfig(kdfDomain = "test/$service")
    val pairing = ByteArray(32) { 5 }
    val host = object : TransportHost<F> {
      override val deviceId = "server"
      override val commands = registry
      override fun capabilities() = TransportCapabilities()
      override fun pairings() = PairingKeyStore {
        PairingKey(if (it == SessionKeys.keyId(pairing, config.kdfDomain)) "reader" else "other", pairing)
      }
    }
    val runtime = TransportRuntime(config, service, encoding)
    val client = runtime.newClient(this, codec, "reader", "Reader", enablePipes = true)
    runtime.newServer(this, codec, host, 0, 0, enablePipes = true).use { server ->
      server.start()
      val endpoint = TransportEndpoint("127.0.0.1", server.boundTcpPort)
      val (left, right) = recordingLinks()
      server.accept(right)
      client.handshake(left, PairingKey("server", pairing)).use { peer ->
        assertTrue(peer.connection.probe(3000))
        assertEquals(1, peer.handshake.serverHello.minor)
        assertEquals(FEATURE_LINK_UPGRADE or FEATURE_DATA_PIPE, codec.offered and codec.accepted)
        assertEquals(1, left.sent.count(RecordCodec::hasUpgradeFlag))
        assertEquals(1, right.sent.count(RecordCodec::hasUpgradeFlag))
        assertTrue(client.attachTcp(peer, pairing, listOf(endpoint)).single().isSuccess)
        withTimeout(3000) { server.connected.first { it["reader"]?.size == 2 } }
        assertTrue(codec.ticketEncodes.get() > 0)
        assertTrue(codec.ticketDecodes.get() > 0)
        assertEquals(value, peer.call(command, value))
        assertTrue(peer.notify(notice, value))
        assertEquals(value, withTimeout(3000) { received.await() })
        peer.openPipe("echo").use { pipe ->
          pipe.write(byteArrayOf(9, 8))
          pipe.closeWrite()
          assertArrayEquals(byteArrayOf(9, 8), pipe.read())
          assertNull(pipe.read())
        }
        if (quic) {
          val other = checkNotNull(server.connectionForUpgrade("reader"))
          attachFake(peer.connection, other, service, encoding)
          withTimeout(3000) { server.connected.first { it["reader"]?.size == 3 } }
          assertEquals(value, peer.call(command, value))
          peer.openPipe("echo").use { pipe ->
            assertEquals("quic", pipe.linkLabel)
            pipe.write(byteArrayOf(9, 8))
            pipe.closeWrite()
            assertArrayEquals(byteArrayOf(9, 8), pipe.read())
            assertNull(pipe.read())
          }
        }
        for ((otherService, otherEncoding) in listOf("bad" to encoding, service to "bad")) {
          val mismatched = TransportRuntime(config, otherService, otherEncoding)
          val wrong = mismatched.newClient(this, codec, "reader", "Reader", enablePipes = true)
          val (dialer, listener) = recordingLinks()
          server.accept(listener)
          wrong.handshake(dialer, PairingKey("server", pairing)).use { rejected ->
            assertTrue(rejected.connection.probe(3000))
            assertEquals(false, rejected.connection.allowsTickets())
            assertTrue(wrong.attachTcp(rejected, pairing, listOf(endpoint)).single().isFailure)
            assertEquals(value, rejected.call(command, value))
            assertEquals(if (quic) 3 else 2, server.connected.value["reader"]?.size)
          }
          assertEquals(value, peer.call(command, value))
        }
      }
    }
  }

  private suspend fun <F : Any> CoroutineScope.attachFake(
    client: PeerConnection<F>,
    server: PeerConnection<F>,
    service: String,
    codec: String,
  ) {
    val clientPin = ByteArray(32) { 8 }
    val serverPin = ByteArray(32) { 9 }
    val flights = fakeQuicFlights(false, ByteArray(16) { 44 }, clientPin, serverPin, service, codec)
    fun create(peer: PeerConnection<F>, serverSide: Boolean): Pair<FakeMultiplexedLink, QuicAuthorization> {
      val generation = peer.nextUpgradeGeneration()
      check(peer.armUpgrade())
      val route = peer.nextQuicRoute(generation, "quic", LinkMedium.LAN, null)
      val transcript = QuicAttachTranscript.freeze(peer.session, DEFAULT_QUIC_ALPN, flights)
      val result = QuicTlsResult(DEFAULT_QUIC_ALPN, if (serverSide) clientPin else serverPin, true, false, false)
      val link = FakeMultiplexedLink(route, !serverSide, result)
      return link to QuicAuthorization(transcript, generation, !serverSide, !serverSide) { 3000 }
    }
    val (left, leftGrant) = create(client, false)
    val (right, rightGrant) = create(server, true)
    left.peer = right
    right.peer = left
    val attach = async { client.attachQuic(left, leftGrant) }
    server.attachQuic(right, rightGrant)
    attach.await()
  }
}

private data class NumberFrame(val tag: Int, val value: Int)
private data class TextFrame(val tag: Int, val value: String)

private class NumberCodec : TestCodec<NumberFrame, Int>(41, 50, 0) {
  override fun frame(tag: Int, value: Int) = NumberFrame(tag, value)
  override fun tagOf(frame: NumberFrame) = frame.tag
  override fun value(frame: NumberFrame) = frame.value
  override fun encodeFrame(frame: NumberFrame): ByteArray =
    ByteBuffer.allocate(8).putInt(frame.tag).putInt(frame.value).array()

  override fun decodeFrame(bytes: ByteArray): NumberFrame {
    require(bytes.size == 8)
    val input = ByteBuffer.wrap(bytes)
    return frame(input.int, input.int)
  }
}

private class TextCodec : TestCodec<TextFrame, String>(42, 70, "") {
  override fun frame(tag: Int, value: String) = TextFrame(tag, value)
  override fun tagOf(frame: TextFrame) = frame.tag
  override fun value(frame: TextFrame) = frame.value
  override fun encodeFrame(frame: TextFrame): ByteArray {
    val text = frame.value.encodeToByteArray()
    return ByteBuffer.allocate(8 + text.size).putInt(frame.tag).putInt(text.size).put(text).array()
  }

  override fun decodeFrame(bytes: ByteArray): TextFrame {
    val input = ByteBuffer.wrap(bytes)
    val tag = input.int
    require(input.int == input.remaining())
    return frame(tag, bytes.decodeToString(8))
  }
}

private abstract class TestCodec<F : Any, V : Any>(
  private val marker: Byte,
  val baseTag: Int,
  private val empty: V,
) : WireCodec<F> {
  private val envelopes = DefaultBinaryWireCodec
  val ticketEncodes = AtomicInteger()
  val ticketDecodes = AtomicInteger()
  @Volatile var offered = 0
  @Volatile var accepted = 0

  abstract fun frame(tag: Int, value: V): F
  abstract fun value(frame: F): V

  private fun wrap(bytes: ByteArray) = byteArrayOf(marker) + bytes
  private fun unwrap(bytes: ByteArray): ByteArray {
    require(bytes.first() == marker)
    return bytes.copyOfRange(1, bytes.size)
  }

  override fun pingFrame(sentAtMs: Long): F = frame(baseTag, empty)
  override fun errorFrame(code: TransportErrorCode, message: String): F = frame(1000 + code.wireCode, empty)
  override fun resetFrame(code: TransportErrorCode, message: String, retryable: Boolean): F =
    frame(2000 + code.wireCode, empty)

  override fun isPing(frame: F): Boolean = tagOf(frame) == baseTag
  override fun extractError(frame: F): WireError? = status(frame, 1000)
  override fun extractReset(frame: F): WireError? = status(frame, 2000)

  private fun status(frame: F, base: Int): WireError? = (tagOf(frame) - base).takeIf { it in 1..999 }
    ?.let { WireError(TransportErrorCode.fromWireCode(it), "status") }

  override fun encodeClientHello(hello: HelloData.Client): ByteArray {
    offered = hello.capabilities.features
    return wrap(envelopes.encodeClientHello(hello))
  }

  override fun decodeClientHello(bytes: ByteArray) = envelopes.decodeClientHello(unwrap(bytes))
  override fun encodeServerHello(hello: HelloData.Server): ByteArray {
    accepted = hello.acceptedFeatures
    return wrap(envelopes.encodeServerHello(hello))
  }

  override fun decodeServerHello(bytes: ByteArray) = envelopes.decodeServerHello(unwrap(bytes))
  override fun encodePairing(message: PairingMessage) = wrap(envelopes.encodePairing(message))
  override fun decodePairing(bytes: ByteArray) = envelopes.decodePairing(unwrap(bytes))
  override fun pairingTranscript(message: PairingData) = wrap(envelopes.pairingTranscript(message))
  override fun encodeTicket(ticket: SessionTicketData): ByteArray {
    ticketEncodes.incrementAndGet()
    return wrap(envelopes.encodeTicket(ticket))
  }

  override fun decodeTicket(bytes: ByteArray): SessionTicketData {
    ticketDecodes.incrementAndGet()
    return envelopes.decodeTicket(unwrap(bytes))
  }

  override fun encodeDiscovery(discovery: DiscoveryData) = wrap(envelopes.encodeDiscovery(discovery))
  override fun decodeDiscovery(bytes: ByteArray) = envelopes.decodeDiscovery(unwrap(bytes))
}
