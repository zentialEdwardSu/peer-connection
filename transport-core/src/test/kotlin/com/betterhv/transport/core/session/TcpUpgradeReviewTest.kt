package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.lan.SessionTicketCodec
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.SessionTicketData
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

class TcpUpgradeReviewTest {
  @Before
  fun worker() = reportUpgradeWorker()

  @Test
  fun publicListenerRejectsTicketsForOtherPortsWhileBoundCandidateStillCommits() = runBlocking {
    val listener = LoopbackUpgradeDriver().also { it.trackedListener = true }
    val dialer = LoopbackUpgradeDriver().also { it.dialGate = CompletableDeferred() }
    val reserved = CompletableDeferred<ByteArray>()
    val wall = AtomicLong(System.currentTimeMillis())
    val clock = AtomicLong()
    var client: PeerConnection<BinaryFrame>? = null
    withUpgradePeers(
      clientDriver = dialer, serverDriver = listener, publicTcp = true, oldTcp = true,
      clock = clock::get, wallClock = wall::get,
      afterOldSend = { fromClient, record ->
        val live = client
        if (fromClient && RecordCodec.hasUpgradeFlag(record) && live != null) {
          val key = live.session.keys.directionKey(Direction.C2S)
          val message = UpgradeCodecV1.decode(RecordCodec.open(key, listOf(record)))
          if (message.opcode == UpgradeOpcode.READY_ACK) {
            message[UpgradeTag.NONCE]?.let(reserved::complete)
          }
        }
      },
    ) { peers ->
      client = peers.client
      val outcome = async { peers.client.tcpUpgrade().request(plan) }
      withTimeout(5000) { dialer.dialStarted.await() }
      val dedicatedPort = listener.listenerPort.await()
      val publicPort = peers.endpoint.boundTcpPort
      assertTrue(dedicatedPort != publicPort)
      assertEquals(UpgradeConnectionState.Armed, peers.server.upgradeState)
      val nonce = withTimeout(5000) { reserved.await() }
      val ticketExpiry = wall.get() + 5000
      wall.set(ticketExpiry)
      assertEquals(0, publicSalt(peers, dedicatedPort, dedicatedPort, nonce, ticketExpiry))
      assertEquals(UpgradeConnectionState.Armed, peers.server.upgradeState)
      wall.addAndGet(-120_000)
      assertEquals(0, publicSalt(peers, publicPort, dedicatedPort, nonce))
      assertEquals(0, publicSalt(peers, publicPort, publicPort, nonce))
      assertEquals(1, peers.server.upgradeRoutes().size)
      assertEquals(0, peers.server.upgradeRoutes().single().route.generation)
      assertFalse(peers.serverNotice.isCompleted)
      assertEquals(16, publicSalt(peers, publicPort, 11))
      awaitUpgrade { peers.server.upgradeRoutes().size == 1 }
      peers.oldClient.close()
      withTimeout(5000) { peers.endpoint.connected.first { it["client"] == emptyList<String>() } }
      assertEquals(0, publicSalt(peers, publicPort, 12))
      val concurrentRejection = async { publicSalt(peers, publicPort, dedicatedPort, nonce) }
      checkNotNull(dialer.dialGate).complete(Unit)
      assertEquals(1L, outcome.await().generation)
      assertEquals(0, concurrentRejection.await())
      assertEquals(0, publicSalt(peers, dedicatedPort, dedicatedPort, nonce))
      withTimeout(5000) { peers.endpoint.connected.first { it["client"] == listOf("lan") } }
      assertEquals(peers.server.session.sessionId, peers.client.session.sessionId)
      assertEquals(2, ping(peers.server))
    }
  }

  @Test
  fun suspendedCloseSealsLegacyAdmissionBeforeReleasingResources() = runBlocking {
    val monotonic = AtomicLong()
    val releasing = CompletableDeferred<Unit>()
    val released = CountDownLatch(1)
    val dialer = LoopbackUpgradeDriver().also { it.dialGate = CompletableDeferred() }
    val listener = LoopbackUpgradeDriver().also {
      it.onLeaseClose = { releasing.complete(Unit); check(released.await(5, TimeUnit.SECONDS)) }
    }
    val disconnects = AtomicInteger()
    withUpgradePeers(clientDriver = dialer, serverDriver = listener, clock = monotonic::get,
      onServerSessionChanged = { if (it.isEmpty()) disconnects.incrementAndGet() },
    ) { peers ->
      val outcome = async { runCatching { peers.client.tcpUpgrade().request(plan) } }
      withTimeout(5000) { dialer.dialStarted.await() }
      peers.oldClient.close()
      withTimeout(5000) { peers.endpoint.connected.first { it["client"] == emptyList<String>() } }
      assertEquals(0, disconnects.get())
      monotonic.set(45_000)
      val expire = async(Dispatchers.IO) { peers.server.tcpUpgrade().checkDeadline() }
      try {
        withTimeout(5000) { releasing.await() }
        assertFalse(peers.server.isOpen)
        val (link, other) = FakeLink.duplex()
        try {
          val cipher = peers.server.session.linkCipher("late", ByteArray(32), link.maxRecordBytes)
          assertEquals(null, peers.server.attachIfOpen(link, cipher))
        } finally {
          other.close()
        }
        assertTrue(peers.server.links.value.isEmpty())
      } finally {
        released.countDown()
      }
      expire.await()
      withTimeout(5000) { peers.server.awaitClosed() }
      withTimeout(5000) { peers.endpoint.connected.first { "client" !in it } }
      awaitUpgrade { disconnects.get() == 1 }
      peers.client.tcpUpgrade().checkDeadline()
      assertTrue(outcome.await().isFailure)
    }
  }

  @Test
  fun preflightDeadlineUsesThirtySecondsEvenWithoutTimerDispatch() = runBlocking {
    for (at in listOf(29_999L, 30_000L, 30_001L)) {
      val clock = AtomicLong()
      val listener = LoopbackUpgradeDriver().also { it.listenGate = CompletableDeferred() }
      withUpgradePeers(serverDriver = listener, clock = clock::get) { peers ->
        val result = async { runCatching { peers.client.tcpUpgrade().request(plan) } }
        withTimeout(5000) { listener.listenerStarted.await() }
        clock.set(at)
        checkNotNull(listener.listenGate).complete(Unit)
        val outcome = withTimeout(5000) { result.await() }
        if (at < 30_000) assertEquals(1L, outcome.getOrThrow().generation)
        else {
          val timeout = outcome.exceptionOrNull() as TransportException
          assertEquals(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, timeout.code)
          assertEquals(0, peers.clientDriver.dials.get())
          assertEquals(0L, peers.server.upgradeRoutes().single().route.generation)
        }
        assertEquals(1, ping(peers.client))
      }
    }
  }

  @Test
  fun parentCancellationAndAuthenticatedFallbackInvalidateLateDial() = runBlocking {
    for (fallback in listOf(false, true)) {
      val released = CompletableDeferred<Unit>()
      val driver = LoopbackUpgradeDriver().also {
        it.dialGate = CompletableDeferred()
        it.ignoreDialCancellation = true
        it.onLeaseClose = { released.complete(Unit) }
      }
      withUpgradePeers(clientDriver = driver) { peers ->
        val outcome = async { runCatching { peers.client.tcpUpgrade().request(plan) } }
        withTimeout(5000) { driver.dialStarted.await() }
        if (fallback) peers.replaceClientWithLegacy() else peers.cancelClientParent()
        withTimeout(5000) { peers.client.awaitClosed() }
        checkNotNull(driver.dialGate).complete(Unit)
        withTimeout(5000) { released.await() }
        assertTrue(outcome.await().isFailure)
        assertTrue(peers.client.links.value.isEmpty())
        awaitUpgrade { driver.openLeases.get() == 0 }
      }
    }
  }

  @Test
  fun serverParentOrSameDeviceReplacementWinsBeforeCommitPublication() = runBlocking {
    for (replace in listOf(false, true)) {
      val entered = CompletableDeferred<Unit>()
      val resume = CompletableDeferred<Unit>()
      val driver = LoopbackUpgradeDriver().also {
        it.beforeSend = { index, _ ->
          if (index == 4) {
            entered.complete(Unit)
            resume.await()
          }
        }
      }
      val disconnects = AtomicInteger()
      withUpgradePeers(serverDriver = driver, onServerSessionChanged = {
        if (it.isEmpty()) disconnects.incrementAndGet()
      }) { peers ->
        val result = async { runCatching { peers.client.tcpUpgrade().request(plan) } }
        withTimeout(5000) { entered.await() }
        if (replace) peers.replaceServerPeer() else peers.cancelServerParent()
        resume.complete(Unit)
        withTimeout(5000) { peers.server.awaitClosed() }
        assertTrue(result.await().isFailure)
        assertTrue(peers.server.upgradeRoutes().isEmpty())
        awaitUpgrade { disconnects.get() == 1 }
        assertEquals(0, driver.openLeases.get())
      }
    }
  }

  @Test
  fun stalePublicProbeAndNewNotificationsCannotEvictOrUseTheDrainingInstance() = runBlocking {
    val inspectProbe = AtomicBoolean()
    val probeReceived = CompletableDeferred<Unit>()
    val releaseExchanges = CompletableDeferred<Unit>()
    val entered = AtomicInteger()
    withUpgradePeers(
      oldTcp = true,
      slow = { entered.incrementAndGet(); releaseExchanges.await() },
      dropOldSend = { fromClient, record ->
        val header = RecordCodec.parse(record).header
        val drop = inspectProbe.get() && !fromClient && header.streamId == 3
        if (drop) probeReceived.complete(Unit)
        drop
      },
    ) { peers ->
      val old = peers.client.upgradeRoutes().single()
      val oldServer = peers.server.upgradeRoutes().single()
      val (left, right) = FakeLink.duplex()
      peers.client.attach(left, peers.client.session.linkCipher("probe-fallback", ByteArray(32), left.maxRecordBytes))
      peers.server.attach(right, peers.server.session.linkCipher("probe-fallback", ByteArray(32), right.maxRecordBytes))
      peers.client.openPipe("echo", old.route.linkLabel).use { pipe ->
        val out = async { peers.client.open(old.route.linkLabel).use { it.request(BinaryFrame(TEST_SLOW)) } }
        val back = async { peers.server.open(oldServer.route.linkLabel).use { it.request(BinaryFrame(TEST_SLOW)) } }
        awaitUpgrade { entered.get() == 2 }
        inspectProbe.set(true)
        val probe = async { peers.client.probe(3000) }
        withTimeout(5000) { probeReceived.await() }
        peers.client.tcpUpgrade().request(plan, old.route)
        assertEquals(LinkState.Draining, old.state)
        assertTrue(probe.await())
        assertEquals(LinkState.Draining, old.state)
        val codec = com.betterhv.transport.core.wire.DefaultBinaryWireCodec
        val notice = codec.encodeFrame(BinaryFrame(TEST_NOTICE, byteArrayOf(12)))
        old.cipher.seal(0, notice).forEach { old.link.send(it) }
        pipe.write(byteArrayOf(1, 2))
        pipe.closeWrite()
        assertArrayEquals(byteArrayOf(2, 1), pipe.read())
        assertEquals(null, pipe.read())
        assertFalse(peers.serverNotice.isCompleted)
        releaseExchanges.complete(Unit)
        assertEquals(TEST_SLOW + 1, out.await().tag)
        assertEquals(TEST_SLOW + 1, back.await().tag)
        withTimeout(5000) { old.done.join() }
        assertTrue(ping(peers.client) > 3)
        echoPipe(peers.server)
      }
    }
  }

  @Test
  fun drainingEofOnlyFailsItsPinnedExchangesAndPipe() = runBlocking {
    val release = CompletableDeferred<Unit>()
    val entered = AtomicInteger()
    val dialClosed = AtomicInteger()
    val listenClosed = AtomicInteger()
    val dialer = LoopbackUpgradeDriver().also { it.onLeaseClose = { dialClosed.incrementAndGet() } }
    val listener = LoopbackUpgradeDriver().also { it.onLeaseClose = { listenClosed.incrementAndGet() } }
    withUpgradePeers(
      clientDriver = dialer, serverDriver = listener, oldTcp = true,
      slow = { entered.incrementAndGet(); release.await() },
    ) { peers ->
      peers.client.tcpUpgrade().request(plan)
      awaitUpgrade { peers.server.upgradeRoutes().singleOrNull()?.route?.generation == 1L }
      val old = peers.client.upgradeRoutes().single()
      val remoteOld = peers.server.upgradeRoutes().single()
      peers.client.openPipe("echo").use { pipe ->
        val out = async { runCatching { peers.client.open().use { it.request(BinaryFrame(TEST_SLOW)) } } }
        val back = async { runCatching { peers.server.open().use { it.request(BinaryFrame(TEST_SLOW)) } } }
        awaitUpgrade { entered.get() == 2 }
        peers.client.tcpUpgrade().request(plan)
        val rpc = async { ping(peers.server) }
        val data = async { echoPipe(peers.client) }
        old.link.close()
        val failures = listOf(out.await().exceptionOrNull(), back.await().exceptionOrNull(),
          runCatching { pipe.read() }.exceptionOrNull())
        failures.forEach {
          assertEquals(TransportErrorCode.ERROR_CONNECTION_REFUSED, (it as ExchangeException).code)
        }
        withTimeout(5000) { old.done.join(); remoteOld.done.join() }
        release.complete(Unit)
        assertTrue(rpc.await() > 2)
        data.await()
        assertEquals(2L, peers.client.upgradeRoutes().single().route.generation)
        assertEquals(2L, peers.server.upgradeRoutes().single().route.generation)
        awaitUpgrade { dialClosed.get() == 1 && listenClosed.get() == 1 }
        assertEquals(1, dialer.openLeases.get())
        assertEquals(1, listener.openLeases.get())
      }
    }
    assertEquals(2, dialClosed.get())
    assertEquals(2, listenClosed.get())
  }

  @Test
  fun wallClockDoesNotExtendGraceAndFinalFlightChecksDeadlineWithoutTimer() = runBlocking {
    for (offset in listOf(-1L, 0L, 1L)) {
      val mono = AtomicLong()
      val wall = AtomicLong(System.currentTimeMillis())
      val last = CompletableDeferred<Unit>()
      val resume = CompletableDeferred<Unit>()
      val driver = LoopbackUpgradeDriver().also {
        it.beforeSend = { index, _ ->
          if (index == 4) {
            last.complete(Unit)
            resume.await()
          }
        }
      }
      withUpgradePeers(serverDriver = driver, clock = mono::get, wallClock = wall::get) { peers ->
        val result = async { runCatching { peers.client.tcpUpgrade().request(plan) } }
        withTimeout(5000) { last.await() }
        wall.addAndGet(120_000)
        peers.client.tcpUpgrade().checkDeadline()
        assertEquals(UpgradeConnectionState.Armed, peers.client.upgradeState)
        wall.addAndGet(-240_000)
        peers.server.tcpUpgrade().checkDeadline()
        assertEquals(UpgradeConnectionState.Armed, peers.server.upgradeState)
        mono.set(45_000 + offset)
        resume.complete(Unit)
        val actual = withTimeout(5000) { result.await() }
        if (offset < 0) {
          assertTrue(actual.isSuccess)
          // The proposer can consume the ACK before the responder publishes its route.
          awaitUpgrade { peers.server.upgradeRoutes().singleOrNull()?.route?.generation == 1L }
          mono.set(60_000)
          peers.client.tcpUpgrade().checkDeadline()
          assertEquals(1, ping(peers.client))
        } else {
          assertTrue(actual.isFailure)
          assertEquals(0, peers.client.upgradeRoutes().single().route.generation)
          assertEquals(0, peers.server.upgradeRoutes().single().route.generation)
        }
      }
    }
  }

  @Test
  fun authenticatedFutureFlightIsRejectedOnceAndTerminalsAreNotEchoed() = runBlocking {
    val replies = mutableListOf<UpgradeMessage>()
    val seen = CompletableDeferred<Unit>()
    var server: PeerConnection<BinaryFrame>? = null
    withUpgradePeers(afterOldSend = { client, record ->
      if (!client && server != null && RecordCodec.hasUpgradeFlag(record)) {
        val key = checkNotNull(server).session.keys.directionKey(Direction.S2C)
        val message = UpgradeCodecV1.decode(RecordCodec.open(key, listOf(record)))
        synchronized(replies) { replies += message }
        seen.complete(Unit)
      }
    }) { peers ->
      server = peers.server
      val client = peers.client
      val route = client.upgradeRoutes().single()
      val id = ByteArray(16) { 42 }
      val future = upgradeMessage(UpgradeOpcode.ACCEPT, id, UpgradeTag.DIGEST to ByteArray(32))
      val abort = upgradeMessage(UpgradeOpcode.ABORT, id, UpgradeTag.REASON to upgradeShort(14))
      client.queueUpgrade(route, UpgradeCodecV1.encode(future)).await()
      withTimeout(5000) { seen.await() }
      client.queueUpgrade(route, UpgradeCodecV1.encode(future)).await()
      client.queueUpgrade(route, UpgradeCodecV1.encode(abort)).await()
      assertEquals(1, ping(client))
      val reply = synchronized(replies) { replies.single() }
      assertEquals(UpgradeOpcode.ABORT, reply.opcode)
      assertEquals(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, reply.reason())
      assertEquals(0, peers.serverDriver.listeners.get())
    }
  }

  private suspend fun publicSalt(peers: UpgradeTestPeers, ticketPort: Int, nonce: Int): Int =
    publicSalt(peers, peers.endpoint.boundTcpPort, ticketPort, ByteArray(16) { nonce.toByte() })

  private suspend fun publicSalt(
    peers: UpgradeTestPeers,
    target: Int,
    ticketPort: Int,
    nonce: ByteArray,
    expiresAtMs: Long = System.currentTimeMillis() + 5000,
  ): Int =
    withContext(Dispatchers.IO) {
      val psk = ByteArray(32) { 7 }
      val ticket = SessionTicketData(
        1, SessionKeys.sessionIdBytes(peers.server.session.sessionId), "server", "client",
        expiresAtMs, ticketPort, nonce,
      )
      try {
        Socket(testLoopbackIp, target).use { connection ->
          connection.soTimeout = 5000
          connection.getOutputStream().write(SessionTicketCodec.seal(psk, ticket))
          connection.getInputStream().readNBytes(16).size
        }
      } catch (_: SocketException) {
        0
      }
    }

  private companion object {
    val plan = TcpUpgradePlan(TcpUpgradeMode.LAN, UpgradeListener.RESPONDER)
  }
}
