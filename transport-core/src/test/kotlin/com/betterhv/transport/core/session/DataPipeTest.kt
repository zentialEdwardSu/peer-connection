package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.TransportEndpoint
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicInteger

class DataPipeTest {
  private val key = ByteArray(32) { 10 }
  private val registry = CommandRegistry<BinaryFrame>()
  private val clientRegistry = CommandRegistry<BinaryFrame>()
  private val command = unaryCommand(
    64, { value: String -> BinaryFrame(64, value.encodeToByteArray()) },
    { it.payload.decodeToString() }, { value: String -> BinaryFrame(65, value.encodeToByteArray()) },
    { it.payload.decodeToString() },
  )
  private val notification = object : Notification<BinaryFrame, String> {
    override val tag = 66
    override fun encode(value: String) = BinaryFrame(tag, value.encodeToByteArray())
    override fun decode(frame: BinaryFrame) = frame.payload.decodeToString()
  }

  @Test
  fun backpressureIsolatedFromOtherPipesCommandsNotificationsAndReverseWrites() {
    val remoteA = CompletableDeferred<DataPipe>()
    val resumeA = CompletableDeferred<Unit>()
    val receivedA = CompletableDeferred<ByteArray>()
    val notified = CompletableDeferred<String>()
    registry.handlePipe("slow") { _, pipe ->
      remoteA.complete(pipe)
      resumeA.await()
      receivedA.complete(pipe.readAll())
    }
    registry.handlePipe("echo") { _, pipe -> pipe.write(pipe.readAll()) }
    registry.register(command) { _, value -> value.uppercase() }
    registry.subscribe(notification) { _, value -> notified.complete(value) }

    withPeer(codec = strictCodec()) { fixture ->
      val peer = fixture.peer
      peer.openPipe("slow").use { slow ->
        val bytes = ByteArray(128 * 1024) { it.toByte() }
        val writer = async(start = CoroutineStart.UNDISPATCHED) {
          slow.write(bytes)
          slow.closeWrite()
        }
        try {
          assertFalse(writer.isCompleted)
          val reverse = byteArrayOf(8, 5, 3)
          val other = async { assertEcho(peer.openPipe("echo"), byteArrayOf(1, 2, 3)) }
          remoteA.await().write(reverse)
          assertArrayEquals(reverse, slow.read())
          assertEquals("HELLO", peer.call(command, "hello"))
          assertTrue(peer.notify(notification, "event"))
          assertEquals("event", notified.await())
          assertTrue(peer.connection.probe(1_000))
          other.await()
          assertFalse(writer.isCompleted)

          resumeA.complete(Unit)
          writer.await()
          assertArrayEquals(bytes, receivedA.await())
          assertNull(slow.read())
        } finally {
          resumeA.complete(Unit)
          writer.cancel()
        }
      }
    }
  }

  @Test
  fun remoteDrainsBeforeEofAndCanStillWriteAfterEof() {
    clientRegistry.handlePipe("reverse") { _, pipe ->
      val drained = pipe.readAll()
      pipe.write(drained.reversedArray())
    }
    withPeer { fixture ->
      val payload = ByteArray(3_000) { it.toByte() }
      fixture.server.openPipe("client", "reverse").use { pipe ->
        pipe.write(payload)
        pipe.closeWrite()
        pipe.closeWrite()
        assertArrayEquals(payload.reversedArray(), pipe.readAll())
      }
    }
  }

  @Test
  fun resetEarlyReturnAndUnknownNameWakeCallers() {
    val remoteFailure = CompletableDeferred<TransportErrorCode>()
    val returnEarly = CompletableDeferred<Unit>()
    registry.handlePipe("reset") { _, pipe ->
      remoteFailure.complete(assertPipeFailure(TransportErrorCode.ERROR_STREAM_RESET) { pipe.read() })
    }
    registry.handlePipe("early") { _, _ -> returnEarly.await() }
    withPeer { fixture ->
      val peer = fixture.peer
      peer.openPipe("reset").reset()
      assertEquals(TransportErrorCode.ERROR_STREAM_RESET, remoteFailure.await())
      assertPipeFailure(TransportErrorCode.ERROR_UNSUPPORTED_MODE) { peer.openPipe("unknown") }
      peer.openPipe("early").use { pipe ->
        val blocked = async(start = CoroutineStart.UNDISPATCHED) {
          assertPipeFailure(TransportErrorCode.ERROR_CANCELLED) { pipe.write(ByteArray(128 * 1024)) }
        }
        assertFalse(blocked.isCompleted)
        returnEarly.complete(Unit)
        blocked.await()
      }
    }
  }

  @Test
  fun dataPipesRequireOptInFromBothPeers() {
    assertPipesDisabled(clientEnabled = true, serverEnabled = false)
    assertPipesDisabled(clientEnabled = false, serverEnabled = true)
    withPeer(useDefaults = true) { fixture -> assertUnsupported(fixture) }
  }

  @Test
  fun pipeFailsWithItsLinkAndCanReopenOnSurvivingBleLink() {
    registry.handlePipe("echo") { _, pipe -> pipe.write(pipe.readAll()) }
    withPeer { fixture ->
      val (server, client, peer) = fixture
      server.start()
      val endpoints = listOf(TransportEndpoint("127.0.0.1", server.boundTcpPort))
      client.attachTcp(peer, key, endpoints).single().getOrThrow()
      server.connected.first { it["client"]?.size == 2 }
      peer.openPipe("echo").use { pipe ->
        assertEquals(PeerConnection.LABEL_LAN, pipe.linkLabel)
        peer.connection.closeLink(PeerConnection.LABEL_LAN)
        assertPipeFailure(TransportErrorCode.ERROR_CONNECTION_REFUSED) { pipe.read() }
      }
      assertTrue(peer.connection.isOpen)
      peer.openPipe("echo").use { pipe ->
        assertEquals(PeerConnection.LABEL_BLE, pipe.linkLabel)
        assertEcho(pipe, byteArrayOf(8, 9))
      }
    }
  }

  @Test
  fun probeSucceedsOverControlQueueWhilePipeIsBackpressured() {
    val resumeSlow = CompletableDeferred<Unit>()
    registry.handlePipe("slow") { _, pipe ->
      resumeSlow.await()
      pipe.readAll()
    }
    withPeer { fixture ->
      fixture.peer.openPipe("slow").use { slow ->
        val writer = async(start = CoroutineStart.UNDISPATCHED) {
          slow.write(ByteArray(32 * 1024) { it.toByte() })
          slow.closeWrite()
        }
        try {
          assertTrue(fixture.peer.connection.probe(500))
          assertTrue(fixture.peer.connection.isOpen)
        } finally {
          resumeSlow.complete(Unit)
          writer.cancel()
        }
      }
    }
  }

  private fun assertPipesDisabled(clientEnabled: Boolean, serverEnabled: Boolean) =
    withPeer(clientEnabled = clientEnabled, serverEnabled = serverEnabled) { fixture ->
      assertUnsupported(fixture)
    }

  private suspend fun assertUnsupported(fixture: Fixture) {
    assertFalse(fixture.peer.connection.supportsPipes)
    val clientError = runCatching { fixture.peer.openPipe("echo") }.exceptionOrNull() as TransportException
    assertEquals(TransportErrorCode.ERROR_UNSUPPORTED_MODE, clientError.code)
    val serverError = runCatching { fixture.server.openPipe("client", "echo") }.exceptionOrNull() as TransportException
    assertEquals(TransportErrorCode.ERROR_UNSUPPORTED_MODE, serverError.code)
    assertTrue(fixture.peer.connection.probe(1_000))
    assertEquals(0, fixture.pipeRecords.get())
  }

  private suspend fun assertEcho(pipe: DataPipe, bytes: ByteArray) = pipe.use {
    it.write(bytes)
    it.closeWrite()
    assertArrayEquals(bytes, it.readAll())
  }

  private suspend fun assertPipeFailure(code: TransportErrorCode, action: suspend () -> Unit): TransportErrorCode {
    val error = runCatching { action() }.exceptionOrNull() as ExchangeException
    assertEquals(code, error.code)
    return error.code
  }

  private suspend fun DataPipe.readAll(): ByteArray {
    val bytes = ByteArrayOutputStream()
    while (true) bytes.write(read() ?: break)
    return bytes.toByteArray()
  }

  private fun strictCodec() = object : WireCodec<BinaryFrame> by DefaultBinaryWireCodec {
    override fun encodeFrame(frame: BinaryFrame) = byteArrayOf(127) + DefaultBinaryWireCodec.encodeFrame(frame)
    override fun decodeFrame(bytes: ByteArray): BinaryFrame {
      require(bytes.first() == 127.toByte())
      return DefaultBinaryWireCodec.decodeFrame(bytes.copyOfRange(1, bytes.size))
    }
  }

  private data class Fixture(
    val server: TransportServer<BinaryFrame>,
    val client: TransportClient<BinaryFrame>,
    val peer: ConnectedPeer<BinaryFrame>,
    val pipeRecords: AtomicInteger,
  )

  private fun withPeer(
    codec: WireCodec<BinaryFrame> = DefaultBinaryWireCodec,
    clientEnabled: Boolean = true,
    serverEnabled: Boolean = true,
    useDefaults: Boolean = false,
    block: suspend CoroutineScope.(Fixture) -> Unit,
  ) = runBlocking {
    withTimeout(8_000) {
      val caps = TransportCapabilities(maxInflightBytes = 4_096)
      val host = object : TransportHost<BinaryFrame> {
        override val deviceId = "server"
        override val commands = registry
        override fun capabilities() = caps
        override fun pairings() = PairingKeyStore { PairingKey("client", key) }
      }
      val client = if (useDefaults) {
        TransportClient(this, codec, "client", "client", commands = clientRegistry)
      } else {
        TransportClient(this, codec, "client", "client", commands = clientRegistry, enablePipes = clientEnabled)
      }
      val server = if (useDefaults) {
        TransportServer(this, codec, host, tcpPort = 0, discoveryPort = 0)
      } else {
        TransportServer(this, codec, host, tcpPort = 0, discoveryPort = 0, enablePipes = serverEnabled)
      }
      server.use {
        val (left, right) = FakeLink.duplex(mtu = 512)
        val pipeRecords = AtomicInteger()
        server.accept(countPipes(right, pipeRecords))
        client.handshake(countPipes(left, pipeRecords), PairingKey(host.deviceId, key), caps).use { peer ->
          server.connected.first { it.containsKey("client") }
          block(Fixture(server, client, peer, pipeRecords))
        }
      }
    }
  }

  private fun countPipes(link: RecordLink, count: AtomicInteger) = object : RecordLink by link {
    override suspend fun send(record: ByteArray) {
      if (RecordCodec.parse(record).header.isPipe) count.incrementAndGet()
      link.send(record)
    }
  }
}
