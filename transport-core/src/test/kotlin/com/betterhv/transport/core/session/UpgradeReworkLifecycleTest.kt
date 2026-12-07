package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.HelloData
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.TransportEndpoint
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

class UpgradeReworkLifecycleTest {
  private val psk = ByteArray(32) { 5 }
  private val codec = DefaultBinaryWireCodec
  private val peerKey = PairingKey("server", psk)
  private val command = unaryCommand(
    55, { number: Int -> BinaryFrame(55, byteArrayOf(number.toByte())) }, { it.payload.single().toInt() },
    { number: Int -> BinaryFrame(56, byteArrayOf(number.toByte())) }, { it.payload.single().toInt() },
  )

  @Test
  fun p1BudgetBoundariesKeepBothEndpointsUsable() = runBlocking {
    for (limit in listOf(19, 49, 50, 175, 176)) {
      for (clientLimited in listOf(true, false)) {
        val (left, right) = recordingLinks()
        val name = if (limit >= 175) "x".repeat(64) else "x"
        val runtime = TransportRuntime(TransportConfig(), name, name)
        val client = runtime.newClient(this, codec, "client", "C")
        val host = Host(if (clientLimited) 0 else limit)
        runtime.newServer(this, codec, host, 0, 0).use { server ->
          val accepted = server.accept(right)
          val capabilities = TransportCapabilities(maxRecordBytes = if (clientLimited) limit else 0)
          client.handshake(left, peerKey, capabilities).use { peer ->
            val enabled = limit >= 176
            assertEquals(enabled, peer.handshake.serverHello.acceptedFeatures and FEATURE_LINK_UPGRADE != 0)
            assertEquals(enabled, peer.connection.session.capabilities.features and FEATURE_LINK_UPGRADE != 0)
            assertEquals(6, peer.call(command, 5))
            withTimeout(3000) {
              accepted.join()
              if (enabled) server.connected.first { it["client"]?.isNotEmpty() == true }
              else assertTrue(server.connected.value.isEmpty())
            }
            assertEquals(if (enabled) 1 else 0, left.sent.count(RecordCodec::hasUpgradeFlag))
            assertEquals(if (enabled) 1 else 0, right.sent.count(RecordCodec::hasUpgradeFlag))
          }
        }
      }
    }
  }

  @Test
  fun r2SmallBudgetCannotGrantTicketsOrReplaceAVerifiedProfile() = runBlocking {
    val config = TransportConfig()
    val runtime = TransportRuntime(config, "s", "c")
    val host = Host()
    val ticketOffers = AtomicInteger()
    val ticketOfferingHost = object : TransportHost<BinaryFrame> by host {
      override fun listenerTicket(client: HelloData.Client, sessionId: ByteArray): SessionTicketData {
        ticketOffers.incrementAndGet()
        return SessionTicketData(1, sessionId, deviceId, client.deviceId, Long.MAX_VALUE, 39817, ByteArray(16))
      }
    }
    runtime.newServer(this, codec, ticketOfferingHost, 0, 0).use { server ->
      server.start()
      val endpoint = TransportEndpoint("127.0.0.1", server.boundTcpPort)
      val verifiedClient = runtime.newClient(this, codec, "client", "Verified")
      val (left, right) = recordingLinks()
      server.accept(right)
      verifiedClient.handshake(left, peerKey).use { verified ->
        val verifiedId = verified.connection.session.sessionId
        assertEquals(2, verified.call(command, 1))
        withTimeout(3000) { server.connected.first { it["client"]?.size == 1 } }
        for ((service, codecId) in listOf("different" to "c", "s" to "different")) {
          for (serverLimited in listOf(false, true)) {
            host.limit = if (serverLimited) 49 else 0
            val other = TransportRuntime(config, service, codecId).newClient(this, codec, "client", "Other")
            val (dialer, listener) = recordingLinks()
            val accepting = server.accept(listener)
            val capabilities = TransportCapabilities(maxRecordBytes = if (serverLimited) 0 else 49)
            other.handshake(dialer, peerKey, capabilities).use { privatePeer ->
              assertEquals(1, privatePeer.handshake.serverHello.minor)
              assertEquals(0, privatePeer.handshake.serverHello.acceptedFeatures and FEATURE_LINK_UPGRADE)
              assertNull(privatePeer.handshake.serverHello.listenerTicket)
              assertEquals(3, privatePeer.call(command, 2))
              withTimeout(3000) { accepting.join() }
              assertTrue(other.attachTcp(privatePeer, psk, listOf(endpoint)).single().isFailure)
              assertEquals(1, server.connected.value["client"]?.size)
              assertEquals(0, host.closed.get())
              assertEquals(4, verified.call(command, 3))
              assertEquals(verifiedId, host.seen.last())
            }
            assertEquals(0, host.closed.get())
          }
        }
        assertEquals(0, ticketOffers.get())
        assertTrue(verifiedClient.attachTcp(verified, psk, listOf(endpoint)).single().isSuccess)
        withTimeout(3000) { server.connected.first { it["client"]?.size == 2 } }
        assertEquals(5, verified.call(command, 4))
        assertEquals(verifiedId, host.seen.last())
      }
      withTimeout(3000) { host.onClosed.await() }
      assertEquals(1, host.closed.get())
    }
  }

  @Test
  fun p1InitializationFailureRevokesAnAcceptedSession() = runBlocking {
    val (left, right) = recordingLinks()
    val runtime = TransportRuntime(TransportConfig(), "s", "c")
    var mtu = 247
    val shrinkingLink = object : RecordLink by right {
      override val maxRecordBytes: Int get() = mtu
      override suspend fun send(record: ByteArray) {
        right.send(record)
        if (RecordCodec.parse(record).header.isResponse) mtu = 90
      }
    }
    val host = Host()
    runtime.newServer(this, codec, host, 0, 0).use { server ->
      val handling = server.accept(shrinkingLink)
      val client = runtime.newClient(this, codec, "client", "C")
      client.handshake(left, peerKey).use { peer ->
        assertTrue(peer.handshake.serverHello.acceptedFeatures and FEATURE_LINK_UPGRADE != 0)
        withTimeout(3000) { peer.connection.awaitClosed() }
      }
      withTimeout(3000) { handling.join() }
      assertTrue(server.connected.value.isEmpty())
      assertEquals(0, host.calls.get())
      assertEquals(0, host.closed.get())
    }
  }

  @Test
  fun p2LateCapsCannotReplaceThePublishedConnectionOrItsTicket() = runBlocking {
    val runtime = TransportRuntime(TransportConfig(), "s", "c")
    val host = Host()
    runtime.newServer(this, codec, host, 0, 0).use { server ->
      server.start()
      val client = runtime.newClient(this, codec, "client", "C")
      val (a, aServer) = recordingLinks()
      val paused = CompletableDeferred<Unit>()
      val resume = CompletableDeferred<Unit>()
      val delayed = object : RecordLink by a {
        override suspend fun send(record: ByteArray) {
          if (RecordCodec.hasUpgradeFlag(record)) {
            paused.complete(Unit)
            resume.await()
          }
          a.send(record)
        }
      }
      val first = server.accept(aServer)
      client.handshake(delayed, peerKey).use { older ->
        withTimeout(3000) {
          paused.await()
          first.join()
        }
        val (b, bServer) = recordingLinks()
        server.accept(bServer)
        client.handshake(b, peerKey).use { newer ->
          assertEquals(2, newer.call(command, 1))
          withTimeout(3000) { server.connected.first { it["client"]?.size == 1 } }
          val id = newer.connection.session.sessionId
          assertEquals(id, host.seen.last())
          resume.complete(Unit)
          withTimeout(3000) { older.connection.awaitClosed() }
          assertEquals(0, host.closed.get())
          assertTrue(newer.connection.isOpen)
          val endpoint = TransportEndpoint("127.0.0.1", server.boundTcpPort)
          assertTrue(client.attachTcp(newer, psk, listOf(endpoint)).single().isSuccess)
          withTimeout(3000) { server.connected.first { it["client"]?.size == 2 } }
          assertEquals(3, newer.call(command, 2))
          assertTrue(host.seen.all { it == id })
        }
        withTimeout(3000) { host.onClosed.await() }
        assertEquals(1, host.closed.get())
        assertTrue(server.connected.value.isEmpty())
      }
    }
  }

  @Test
  fun p3ImmediateFallbackTicketWaitsForReplyCompletionOrClosesOnFailure() = runBlocking {
    for (failReply in listOf(false, true)) {
      val (dialer, listener) = recordingLinks()
      val resume = CompletableDeferred<Unit>()
      val ticketRead = CompletableDeferred<Unit>()
      val monitoredCodec = object : WireCodec<BinaryFrame> by codec {
        override fun decodeTicket(bytes: ByteArray): SessionTicketData = codec.decodeTicket(bytes).also {
          ticketRead.complete(Unit)
        }
      }
      val delayedReply = object : RecordLink by listener {
        override suspend fun send(record: ByteArray) {
          val fragment = RecordCodec.parse(record)
          listener.send(record)
          if (fragment.header.isResponse && fragment.index == fragment.count - 1) {
            resume.await()
            if (failReply) throw IOException("fixture ServerHello send failed")
          }
        }
      }
      val host = Host()
      val runtime = TransportRuntime(TransportConfig(), "s", "c")
      runtime.newServer(this, monitoredCodec, host, 0, 0).use { server ->
        server.start()
        val serverJob = server.accept(delayedReply)
        val client = TransportClient(this, codec, "client", "C")
        client.handshake(dialer, peerKey).use { peer ->
          assertEquals(0, peer.handshake.serverHello.minor)
          val endpoint = TransportEndpoint("127.0.0.1", server.boundTcpPort)
          val attach = async { client.attachTcp(peer, psk, listOf(endpoint)).single() }
          withTimeout(2000) { ticketRead.await() }
          val queuedRpc = async { runCatching { peer.call(command, 6) } }
          assertNull(withTimeoutOrNull(100) { attach.await() })
          assertFalse(queuedRpc.isCompleted)
          assertEquals(0, host.calls.get())
          assertTrue(server.connected.value.isEmpty())
          resume.complete(Unit)
          serverJob.join()
          assertEquals(!failReply, attach.await().isSuccess)
          assertEquals(!failReply, queuedRpc.await().isSuccess)
          if (failReply) {
            withTimeout(3000) { peer.connection.awaitClosed() }
            assertFalse(peer.connection.isOpen)
            assertTrue(server.connected.value.isEmpty())
            assertEquals(0, host.calls.get())
          } else {
            withTimeout(3000) { server.connected.first { it["client"]?.size == 2 } }
            assertEquals(7, queuedRpc.await().getOrThrow())
            assertEquals(8, peer.call(command, 7))
          }
        }
      }
    }
  }

  private inner class Host(@Volatile var limit: Int = 0) : TransportHost<BinaryFrame> {
    override val deviceId = "server"
    val calls = AtomicInteger()
    val closed = AtomicInteger()
    val seen = CopyOnWriteArrayList<Long>()
    val onClosed = CompletableDeferred<Unit>()
    override val commands = CommandRegistry<BinaryFrame>().apply {
      register(command) { peer, value ->
        seen += peer.sessionId
        calls.incrementAndGet()
        value + 1
      }
    }
    override fun capabilities() = TransportCapabilities(maxRecordBytes = limit)
    override fun pairings() = PairingKeyStore { PairingKey("client", psk) }
    override fun onSessionChanged(peerDeviceId: String, links: List<String>) {
      if (links.isEmpty()) {
        closed.incrementAndGet()
        onClosed.complete(Unit)
      }
    }
  }
}
