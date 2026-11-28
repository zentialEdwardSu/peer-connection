package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.lan.LanDiscovery
import com.betterhv.transport.core.lan.LanDiscoveryCodec
import com.betterhv.transport.core.lan.TcpAttach
import com.betterhv.transport.core.pairing.PairingException
import com.betterhv.transport.core.pairing.PairingInitiator
import com.betterhv.transport.core.pairing.PairingOutcome
import com.betterhv.transport.core.pairing.PairingResponder
import com.betterhv.transport.core.resume.MemoryByteSink
import com.betterhv.transport.core.resume.PayloadSource
import com.betterhv.transport.core.resume.StreamChunk
import com.betterhv.transport.core.resume.StreamFrameAdapter
import com.betterhv.transport.core.resume.receiveStream
import com.betterhv.transport.core.resume.sendStream
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.DiscoveryData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.TransportEndpoint
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicReference

class DefaultBinaryEndToEndTest {
  private val codec = DefaultBinaryWireCodec
  private val bytes = ByteArray(90_000) { (it * 31).toByte() }
  private val source = PayloadSource.of(bytes)
  private val command = unaryCommand(
    100, { value: String -> BinaryFrame(100, value.encodeToByteArray()) },
    { it.payload.decodeToString() }, { value: String -> BinaryFrame(101, value.encodeToByteArray()) },
    { it.payload.decodeToString() },
  )
  private val notice = object : Notification<BinaryFrame, String> {
    override val tag = 150
    override fun encode(value: String) = BinaryFrame(tag, value.encodeToByteArray())
    override fun decode(frame: BinaryFrame): String = frame.payload.decodeToString()
  }
  private val streamFrames = object : StreamFrameAdapter<BinaryFrame> {
    override fun dataFrame(offset: Long, bytes: ByteArray): BinaryFrame =
      BinaryFrame(201, ByteBuffer.allocate(8 + bytes.size).putLong(offset).put(bytes).array())

    override fun completeFrame(totalBytes: Long, sha256: ByteArray): BinaryFrame = BinaryFrame(202, sha256)

    override fun extractData(frame: BinaryFrame): StreamChunk? =
      if (frame.tag == 201) {
        StreamChunk(ByteBuffer.wrap(frame.payload).long, frame.payload.copyOfRange(8, frame.payload.size))
      } else {
        null
      }

    override fun isComplete(frame: BinaryFrame): Boolean = frame.tag == 202
  }
  private val download = object : Command<BinaryFrame, Unit, ByteArray> {
    override val openingTag = 200

    override suspend fun call(exchange: Exchange<BinaryFrame>, request: Unit): ByteArray {
      exchange.send(BinaryFrame(openingTag))
      val sink = MemoryByteSink(bytes.size)
      exchange.receiveStream(sink, streamFrames, source.length, source.sha256)
      return sink.bytes
    }

    override suspend fun serve(
      exchange: Exchange<BinaryFrame>,
      firstFrame: BinaryFrame,
      handler: suspend (Unit) -> ByteArray,
    ) {
      handler(Unit)
      exchange.sendStream(source, streamFrames)
    }
  }

  @Test
  fun pairsAndRunsCommandsAndStreamsOverFragmentedFakeLinks() = runBlocking {
    exercise(tcp = false)
  }

  @Test
  fun discoversPairsAttachesAndRunsCommandsAndStreamsOverLoopback() = runBlocking {
    exercise(tcp = true)
  }

  @Test
  fun handshakeTimeoutThrowsHandshakeExceptionNotCancellation() = runBlocking {
    val (dialer, listener) = FakeLink.duplex(mtu = 244)
    val client = TransportClient(this, codec, "reader", "Sensor Reader")
    val error = runCatching {
      client.handshake(dialer, PairingKey("service", ByteArray(32) { 1 }), timeoutMillis = 50L)
    }.exceptionOrNull()
    assertTrue("Expected HandshakeException, got $error", error is HandshakeException)
    assertEquals(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, (error as HandshakeException).code)
    listener.close()
  }

  @Test
  fun cancelledPairingResponderRejectsPendingConfirm() = runBlocking {
    val responderRef = AtomicReference<PairingResponder?>(
      PairingResponder("123456", "service", "Sensor Service", codec = codec),
    )
    var pairedCalled = false
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "service"
      override val commands = CommandRegistry<BinaryFrame>()
      override fun capabilities() = TransportCapabilities(deviceName = "Sensor Service")
      override fun pairings() = PairingKeyStore { null }
      override fun pairingResponder() = responderRef.get()
      override fun onPaired(outcome: PairingOutcome) { pairedCalled = true }
    }
    TransportServer(this, codec, host, tcpPort = 0, discoveryPort = 0).use { server ->
      val (dialer, listener) = FakeLink.duplex(mtu = 182)
      server.accept(listener)
      val initiator = PairingInitiator("123456", "reader", "Sensor Reader", codec = codec)
      val flights = ControlFlights(dialer, codec, TransportConfig.DEFAULT)
      flights.sendPairing(initiator.start(), response = false, messageId = 1)
      val challenge = flights.receivePairing()
      val confirm = initiator.onChallenge(challenge)
      // Simulate user cancelling or replacing the code before Confirm arrives.
      responderRef.set(null)
      flights.sendPairing(confirm, response = false, messageId = 2)
      val result = flights.receivePairing()
      val error = runCatching { initiator.onResult(result) }.exceptionOrNull()
      assertTrue("Expected PairingException, got $error", error is PairingException)
      assertEquals(TransportErrorCode.ERROR_PENDING_APPROVAL, (error as PairingException).code)
      assertFalse(pairedCalled)
      dialer.close()
    }
  }

  @Test
  fun pairsAndHandshakesOnSameTcpControlLink() = runBlocking {
    val paired = CompletableDeferred<PairingOutcome>()
    val srp = PairingResponder("123456", "service", "Sensor Service", codec = codec)
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "service"
      override val commands = CommandRegistry<BinaryFrame>()
      override fun capabilities() = TransportCapabilities(deviceName = "Sensor Service")
      override fun pairingResponder() = srp
      override fun pairings() = PairingKeyStore { id ->
        if (!paired.isCompleted) null else paired.getCompletedSafely()?.takeIf {
          SessionKeys.keyId(it.psk) == id
        }?.let { PairingKey(it.peerDeviceId, it.psk) }
      }
      override fun onPaired(outcome: PairingOutcome) { paired.complete(outcome) }
    }
    val client = TransportClient(this, codec, "reader", "Sensor Reader")
    TransportServer(this, codec, host, tcpPort = 0, discoveryPort = 0).use { server ->
      server.start()
      val link = TcpAttach.dialControl("127.0.0.1", server.boundTcpPort)
      val outcome = client.pair(link, "123456")
      assertArrayEquals(paired.await().psk, outcome.psk)
      client.handshake(link, PairingKey(outcome.peerDeviceId, outcome.psk)).use { peer ->
        assertTrue(peer.connection.probe(3_000))
      }
    }
  }

  private suspend fun CoroutineScope.exercise(tcp: Boolean) {
    val config = if (tcp) TransportConfig() else TransportConfig(
      magic0 = 0x50, magic1 = 0x54, version = 7, kdfDomain = "reader/transport",
      minorMin = 1, minorMax = 3,
    )
    val incoming = CompletableDeferred<String>()
    val outgoing = CompletableDeferred<String>()
    val paired = CompletableDeferred<PairingOutcome>()
    val registry = CommandRegistry<BinaryFrame>()
    registry.register(command) { peer, query -> "${peer.peerDeviceId}:$query" }
    registry.register(download) { _, _ -> bytes }
    registry.subscribe(notice) { _, value -> incoming.complete(value) }
    val srp = PairingResponder("123456", "service", "Sensor Service", codec = codec, config = config)
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "service"
      override val commands = registry
      override fun capabilities() = TransportCapabilities(deviceName = "Sensor Service")
      override fun pairingResponder() = srp

      override fun pairings() = PairingKeyStore { id ->
        if (!paired.isCompleted) null else paired.getCompletedSafely()?.takeIf {
          SessionKeys.keyId(it.psk, config.kdfDomain) == id
        }?.let { PairingKey(it.peerDeviceId, it.psk) }
      }

      override fun onPaired(outcome: PairingOutcome) {
        paired.complete(outcome)
      }

      override fun discovery(boundPort: Int) = DiscoveryData(
        identityHash = LanDiscoveryCodec.identityHash(deviceId), tcpPort = boundPort, deviceName = "Sensor Service",
      )
    }
    val client = TransportClient(this, codec, "reader", "Sensor Reader", config)
    client.commands.subscribe(notice) { _, value -> outgoing.complete(value) }
    TransportServer(this, codec, host, config, tcpPort = 0, discoveryPort = 0).use { server ->
      val endpoint = if (tcp) {
        server.start()
        val target = LanDiscovery.probe(
          2_000, port = server.boundDiscoveryPort, targets = listOf(InetAddress.getByName("127.0.0.1")),
          until = { true },
        ).single()
        assertEquals("Sensor Service", target.discovery.deviceName)
        TransportEndpoint(target.host, target.tcpPort)
      } else {
        null
      }
      suspend fun dial(): RecordLink {
        if (endpoint != null) return TcpAttach.dialControl(endpoint.host, endpoint.port, config = config)
        val (dialer, listener) = FakeLink.duplex(mtu = 100)
        server.accept(listener)
        return dialer
      }
      val rejection = runCatching { client.handshake(dial(), PairingKey("service", ByteArray(32))) }
      assertEquals(TransportErrorCode.ERROR_UNKNOWN_PAIRING, (rejection.exceptionOrNull() as HandshakeException).code)
      val outcome = client.pair(dial(), "123456")
      assertArrayEquals(paired.await().psk, outcome.psk)
      client.handshake(dial(), PairingKey(outcome.peerDeviceId, outcome.psk)).use { peer ->
        assertEquals(config.minorMax, peer.handshake.serverHello.minor)
        withTimeout(3_000) { server.connected.first { "reader" in it } }
        if (endpoint != null) {
          assertTrue(client.attachTcp(peer, outcome.psk, listOf(endpoint)).single().isSuccess)
          withTimeout(3_000) { server.connected.first { it.getValue("reader").size == 2 } }
        }
        assertTrue(peer.connection.probe(3_000))
        assertEquals("reader:temperature", peer.call(command, "temperature"))
        assertArrayEquals(bytes, peer.call(download, Unit))
        assertTrue(peer.notify(notice, "threshold changed"))
        assertEquals("threshold changed", withTimeout(3_000) { incoming.await() })
        assertTrue(server.notifyPeer("reader", notice, "sample ready"))
        assertEquals("sample ready", withTimeout(3_000) { outgoing.await() })
      }
    }
  }

  @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
  private fun CompletableDeferred<PairingOutcome>.getCompletedSafely(): PairingOutcome? =
    if (isCompleted) getCompleted() else null
}
