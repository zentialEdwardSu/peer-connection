package com.betterhv.transport.core.session

import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

class PeerConnectionTest {
  private val psk = ByteArray(SessionKeys.KEY_BYTES) { (it * 7 + 3).toByte() }
  private val sessionBytes = ByteArray(SessionKeys.SESSION_ID_BYTES) { (it + 11).toByte() }
  private val sessionId = SessionKeys.sessionIdLong(sessionBytes)
  private val keys = SessionKeys.derive(
    psk,
    SessionKeys.keyId(psk),
    ByteArray(SessionKeys.NONCE_BYTES) { 1 },
    ByteArray(SessionKeys.NONCE_BYTES) { 2 },
    sessionBytes,
  )
  private val negotiated = NegotiatedCapabilities(
    transports = 1 or 2,
    maxStreams = 8,
    maxRecordBytes = 64 * 1024,
    maxInflightBytes = 4L * 1024 * 1024,
    features = 0,
  )

  private fun pingFrame(ts: Long): BinaryFrame = DefaultBinaryWireCodec.pingFrame(ts)

  @Test
  fun tracksHighestRemoteIdPerLinkSoFasterLanDoesNotDropSlowerBleRequests() = runBlocking {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val serverSession = ProtocolSession("tablet", sessionId, keys, negotiated, initiator = false)
    val clientSession = ProtocolSession("phone", sessionId, keys, negotiated, initiator = true)
    val bleCipherClient = clientSession.handshakeLinkCipher(512)
    val bleCipherServer = serverSession.handshakeLinkCipher(512)
    val lanSalt = ByteArray(32) { 5 }
    val lanCipherClient = clientSession.linkCipher(PeerConnection.LABEL_TCP, lanSalt, 64 * 1024)
    val lanCipherServer = serverSession.linkCipher(PeerConnection.LABEL_TCP, lanSalt, 64 * 1024)

    val served = CopyOnWriteArrayList<Pair<Int, Long>>()
    lateinit var clientBle: ChannelRecordLink
    lateinit var serverBle: ChannelRecordLink
    lateinit var clientLan: ChannelRecordLink
    lateinit var serverLan: ChannelRecordLink

    clientBle = ChannelRecordLink(PeerConnection.LABEL_BLE, 512, { serverBle.offer(it) })
    serverBle = ChannelRecordLink(PeerConnection.LABEL_BLE, 512, { clientBle.offer(it) })
    clientLan = ChannelRecordLink(PeerConnection.LABEL_LAN, 64 * 1024, { serverLan.offer(it) })
    serverLan = ChannelRecordLink(PeerConnection.LABEL_LAN, 64 * 1024, { clientLan.offer(it) })

    val serverConn = PeerConnection(
      session = serverSession,
      parentScope = scope,
      codec = DefaultBinaryWireCodec,
      responder = { exchange, first ->
        served += exchange.id to java.nio.ByteBuffer.wrap(first.payload).long
        exchange.send(first)
      },
    )
    val clientConn = PeerConnection(
      session = clientSession,
      parentScope = scope,
      codec = DefaultBinaryWireCodec,
      responder = { _, _ -> },
    )
    try {
      serverConn.attach(serverBle, bleCipherServer)
      serverConn.attach(serverLan, lanCipherServer)
      clientConn.attach(clientBle, bleCipherClient)
      clientConn.attach(clientLan, lanCipherClient)
      withTimeout(2_000) { serverConn.links.first { it.size == 2 } }

      // Open BLE exchange (id=1) first, then LAN exchange (id=3).
      // Execute LAN (id=3) BEFORE BLE (id=1) so server sees id=3 on LAN first, then id=1 on BLE.
      val bleExchange = clientConn.open(PeerConnection.LABEL_BLE)
      val lanExchange = clientConn.open(PeerConnection.LABEL_LAN)
      assertEquals(1, bleExchange.id)
      assertEquals(3, lanExchange.id)

      val lanReply = lanExchange.use { it.request(pingFrame(300L), 2_000) }
      assertEquals(300L, java.nio.ByteBuffer.wrap(lanReply.payload).long)

      val bleReply = bleExchange.use { it.request(pingFrame(100L), 2_000) }
      assertEquals(100L, java.nio.ByteBuffer.wrap(bleReply.payload).long)
      assertEquals(setOf(1, 3), served.map { it.first }.toSet())

      // A stale lower stream id (1) on the same LAN link (after id=3) must be dropped.
      lanCipherClient.seal(1, DefaultBinaryWireCodec.encodeFrame(pingFrame(999L))).forEach { clientLan.send(it) }
      val newerLan = clientConn.open(PeerConnection.LABEL_LAN).use { it.request(pingFrame(500L), 2_000) }
      assertEquals(500L, java.nio.ByteBuffer.wrap(newerLan.payload).long)
      assertEquals(false, served.any { it.second == 999L })
    } finally {
      clientConn.close()
      serverConn.close()
      scope.cancel()
    }
  }

  @Test
  fun unauthenticatedFragmentDoesNotExtendHalfOpenDeadline() = runBlocking {
    val clock = AtomicLong()
    val receiver = ProtocolSession("client", sessionId, keys, negotiated, initiator = false)
    val sender = ProtocolSession("server", sessionId, keys, negotiated, initiator = true)
    val waitingForNext = CompletableDeferred<Unit>()
    val releaseFragment = CompletableDeferred<Unit>()
    val fragment = sender.handshakeLinkCipher(128).seal(0, ByteArray(200)).first()
    fragment[fragment.lastIndex] = (fragment.last() + 1).toByte()
    val backing = ChannelRecordLink(PeerConnection.LABEL_BLE, 128, {})
    val link = object : RecordLink by backing {
      private var started = false

      override suspend fun receive(): ByteArray? {
        if (!started) {
          started = true
          releaseFragment.await()
          return fragment
        }
        waitingForNext.complete(Unit)
        return backing.receive()
      }
    }
    val connection = PeerConnection(
      receiver, this, DefaultBinaryWireCodec, { _, _ -> },
      keepaliveMillis = 100, halfOpenMillis = 1_000, clock = clock::get,
    )
    connection.use {
      val detached = connection.attach(link, receiver.handshakeLinkCipher(link.maxRecordBytes))
      clock.set(900)
      releaseFragment.complete(Unit)
      withTimeout(2_000) { waitingForNext.await() }
      assertEquals(900L, connection.idleMillis())
      clock.set(1_000)
      withTimeout(2_000) { detached.join() }
      connection.awaitClosed()
    }
  }

  @Test
  fun probeDetachesDeadPreferredLinkAndUsesHealthySecondaryLink() = runBlocking {
    val clientSession = ProtocolSession("server", sessionId, keys, negotiated, initiator = true)
    val serverSession = ProtocolSession("client", sessionId, keys, negotiated, initiator = false)
    val (clientBle, serverBle) = FakeLink.duplex()
    val deadLan = ChannelRecordLink(PeerConnection.LABEL_LAN, 512, {})
    routedConnection(serverSession, this, DefaultBinaryWireCodec, CommandRegistry()).use { server ->
      routedConnection(clientSession, this, DefaultBinaryWireCodec, CommandRegistry()).use { client ->
        server.attach(serverBle, serverSession.handshakeLinkCipher(serverBle.maxRecordBytes))
        client.attach(clientBle, clientSession.handshakeLinkCipher(clientBle.maxRecordBytes))
        val salt = ByteArray(32) { 5 }
        client.attach(deadLan, clientSession.linkCipher(PeerConnection.LABEL_TCP, salt, deadLan.maxRecordBytes))
        assertEquals(listOf(PeerConnection.LABEL_LAN, PeerConnection.LABEL_BLE), client.links.value)
        assertTrue(client.probe(1_000))
        assertEquals(listOf(PeerConnection.LABEL_BLE), client.links.value)
        assertTrue(client.isOpen)
      }
    }
  }
}
