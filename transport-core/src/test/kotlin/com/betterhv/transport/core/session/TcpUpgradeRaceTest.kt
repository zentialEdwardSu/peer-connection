package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.ConcurrentHashMap

class TcpUpgradeRaceTest {
  @Before
  fun reportWorker() = reportUpgradeWorker()

  @Test
  fun b4PreflightDeniesUnsafeNetworkAndAllowsVerifiedIndependentRoute() = runBlocking {
    for (impact in listOf(
      UpgradeNetworkImpact(true, false, true),
      UpgradeNetworkImpact(true, true, false),
    )) {
      val driver = LoopbackUpgradeDriver().also { it.impact = impact }
      withUpgradePeers(clientDriver = driver) { peers ->
        val result = runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.INITIATOR)) }
        val expected = if (impact.authorized) TransportErrorCode.ERROR_UNSUPPORTED_MODE
        else TransportErrorCode.ERROR_CANCELLED
        assertEquals(expected, (result.exceptionOrNull() as TransportException).code)
        assertEquals(0, driver.listeners.get())
        assertEquals(0, driver.dials.get())
        assertEquals(1, ping(peers.client))
      }
    }

    val driver = LoopbackUpgradeDriver().also { it.impact = UpgradeNetworkImpact(true, false, true) }
    withUpgradePeers(clientDriver = driver) { peers ->
      val (left, right) = FakeLink.duplex()
      val salt = ByteArray(32) { 15 }
      addBle(peers.client, left, salt)
      addBle(peers.server, right, salt)
      peers.client.tcpUpgrade().request(lan(UpgradeListener.INITIATOR))
      assertEquals(1, driver.listeners.get())
      assertTrue(peers.client.upgradeRoutes().any { it.route.generation == 0L && it.link.label == "lan" })
      assertEquals(1, ping(peers.client))
    }
  }

  @Test
  fun b4PreflightRechecksAuthorizationBeforeListenerPreparation() = runBlocking {
    val checks = AtomicInteger()
    val driver = LoopbackUpgradeDriver().also {
      it.inspectImpact = {
        if (checks.incrementAndGet() < 3) UpgradeNetworkImpact(false, true, true)
        else UpgradeNetworkImpact(true, false, false)
      }
    }
    withUpgradePeers(clientDriver = driver) { peers ->
      val outcome = runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.INITIATOR)) }
      assertEquals(TransportErrorCode.ERROR_CANCELLED, (outcome.exceptionOrNull() as TransportException).code)
      assertTrue(checks.get() >= 3)
      assertEquals(0, driver.listeners.get())
      assertEquals(0, peers.serverDriver.dials.get())
      assertEquals(1, ping(peers.client))
      assertEquals(2, ping(peers.server))
    }
  }

  @Test
  fun b3BothProbeDirectionsCompleteBeforeLastOldTcpLossAndCommit() = runBlocking {
    val confirming = CompletableDeferred<Unit>()
    val release = CompletableDeferred<Unit>()
    val driver = LoopbackUpgradeDriver().also {
      it.beforeSend = { index, _ ->
        if (index == 4) {
          confirming.complete(Unit)
          release.await()
        }
      }
    }
    withUpgradePeers(serverDriver = driver, oldTcp = true) { peers ->
      val attempt = async { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) }
      withTimeout(5000) { confirming.await() }
      peers.oldClient.close()
      awaitUpgrade { peers.client.upgradeState == UpgradeConnectionState.Suspended }
      awaitUpgrade { peers.server.upgradeState == UpgradeConnectionState.Suspended }
      assertTrue(peers.client.links.value.isEmpty())
      assertTrue(peers.server.links.value.isEmpty())
      release.complete(Unit)
      assertEquals(1L, attempt.await().generation)
      assertEquals(1, ping(peers.client))
      assertEquals(2, ping(peers.server))
    }
  }

  @Test
  fun b3BeforeReadyLastControlLossClosesWithoutExtendingSession() = runBlocking {
    val driver = LoopbackUpgradeDriver().also { it.listenGate = CompletableDeferred() }
    withUpgradePeers(serverDriver = driver) { peers ->
      val outcome = async { runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) } }
      driver.listenerStarted.await()
      peers.oldClient.close()
      peers.client.awaitClosed()
      peers.server.awaitClosed()
      assertTrue(outcome.await().isFailure)
      checkNotNull(driver.listenGate).complete(Unit)
      assertEquals(0, driver.openLeases.get())
      assertEquals(UpgradeConnectionState.Closed, peers.client.upgradeState)
      assertEquals(UpgradeConnectionState.Closed, peers.server.upgradeState)
    }
  }

  @Test
  fun b3ReadyAloneDoesNotArmAndNoLateListenerCanRestoreClosedSession() = runBlocking {
    val blocked = CompletableDeferred<Unit>()
    val readyAck = CompletableDeferred<Unit>()
    val clientWrites = AtomicInteger()
    withUpgradePeers(beforeOldSend = { client, record ->
      if (client && RecordCodec.hasUpgradeFlag(record) && clientWrites.incrementAndGet() == 3) {
        readyAck.complete(Unit)
        blocked.await()
      }
    }) { peers ->
      val attempt = async { runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) } }
      readyAck.await()
      assertEquals(UpgradeConnectionState.Active, peers.client.upgradeState)
      assertEquals(UpgradeConnectionState.Active, peers.server.upgradeState)
      peers.oldClient.close()
      peers.client.awaitClosed()
      peers.server.awaitClosed()
      blocked.complete(Unit)
      assertTrue(attempt.await().isFailure)
      assertEquals(0, peers.clientDriver.dials.get())
    }
  }

  @Test
  fun b2CloseLabelClosesBothReadyInstancesAndItsAttachingCandidate() = runBlocking {
    val candidateStarted = CompletableDeferred<Unit>()
    val unblock = CompletableDeferred<Unit>()
    val driver = LoopbackUpgradeDriver().also {
      it.beforeSend = { index, _ ->
        if (index == 1) {
          candidateStarted.complete(Unit)
          unblock.await()
        }
      }
    }
    withUpgradePeers(clientDriver = driver) { peers ->
      val (left, right) = FakeLink.duplex()
      val salt = ByteArray(32) { 32 }
      peers.client.attach(labelLan(left), peers.client.session.linkCipher("same-label", salt, left.maxRecordBytes))
      peers.server.attach(labelLan(right), peers.server.session.linkCipher("same-label", salt, right.maxRecordBytes))
      assertEquals(listOf("lan", "lan"), peers.client.links.value)
      val attempt = async { runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) } }
      candidateStarted.await()
      assertEquals(listOf("lan", "lan"), peers.client.links.value)
      peers.client.closeLink("lan")
      unblock.complete(Unit)
      peers.client.awaitClosed()
      assertTrue(attempt.await().isFailure)
      assertTrue(peers.client.links.value.isEmpty())
      awaitUpgrade { driver.openLeases.get() == 0 }
    }
  }

  @Test
  fun b5AuthenticatedWrongBindingAndCandidateBusinessNeverPublish() = runBlocking {
    for (fault in CandidateFault.entries) {
      val driver = LoopbackUpgradeDriver()
      withUpgradePeers(clientDriver = driver) { peers ->
        val old = peers.client.upgradeRoutes().single()
        driver.mutate = { index, record ->
          if (index != fault.recordNumber) record else mutateCandidate(peers.client, driver, record, fault)
        }
        val result = runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) }
        assertTrue(result.isFailure)
        assertFalse(peers.serverNotice.isCompleted)
        assertTrue(peers.client.upgradeRoutes().single() === old)
        assertEquals(0, peers.server.upgradeRoutes().single().route.generation)
        assertEquals(1, ping(peers.client))
      }
    }
  }

  @Test
  fun b6SimultaneousProposalsHaveOneWinnerAndCleanupIsBounded() = runBlocking {
    val entered = List(2) { CompletableDeferred<Unit>() }
    val counts = List(2) { AtomicInteger() }
    val release = CompletableDeferred<Unit>()
    withUpgradePeers(beforeOldSend = { client, record ->
      val side = if (client) 0 else 1
      if (RecordCodec.hasUpgradeFlag(record) && counts[side].incrementAndGet() == 2) {
        entered[side].complete(Unit)
        release.await()
      }
    }) { peers ->
      val left = async { runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) } }
      val right = async { runCatching { peers.server.tcpUpgrade().request(lan(UpgradeListener.INITIATOR)) } }
      entered.forEach { it.await() }
      release.complete(Unit)
      assertTrue(left.await().isSuccess)
      assertEquals(
        TransportErrorCode.ERROR_BUSY,
        (right.await().exceptionOrNull() as TransportException).code,
      )
      assertEquals(1, peers.serverDriver.listeners.get())
      assertEquals(0, peers.clientDriver.listeners.get())
      assertEquals(1, ping(peers.client))
      assertEquals(2, ping(peers.server))
    }
  }

  @Test
  fun b6CloseAndDeadlineWinAgainstAnInFlightCommitAck() = runBlocking {
    for (explicit in listOf(false, true)) {
      val now = AtomicLong()
      val ack = CompletableDeferred<Unit>()
      val blocked = CompletableDeferred<Unit>()
      val driver = LoopbackUpgradeDriver().also {
        it.beforeSend = { index, _ ->
          if (index == 4) {
            ack.complete(Unit)
            blocked.await()
          }
        }
      }
      withUpgradePeers(serverDriver = driver, clock = now::get) { peers ->
        val attempt = async {
          runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) }
        }
        withTimeout(5000) { ack.await() }
        assertEquals(0, peers.server.upgradeRoutes().single().route.generation)
        if (explicit) {
          peers.server.close()
        } else {
          now.set(45_000)
          peers.server.tcpUpgrade().checkDeadline()
        }
        blocked.complete(Unit)
        assertTrue(attempt.await().isFailure)
        if (explicit) {
          peers.client.awaitClosed()
          assertEquals(UpgradeConnectionState.Closed, peers.server.upgradeState)
        } else {
          assertEquals(0, peers.client.upgradeRoutes().single().route.generation)
          assertEquals(0, peers.server.upgradeRoutes().single().route.generation)
        }
      }
    }
  }

  @Test
  fun b6LateDriverCompletionAfterPairingRevocationCannotOpenListener() = runBlocking {
    val blocked = CompletableDeferred<Unit>()
    val prepared = CompletableDeferred<Unit>()
    val driver = LoopbackUpgradeDriver().also {
      it.listenGate = blocked
      it.afterListenGate = { prepared.complete(Unit) }
      it.ignoreListenCancellation = true
    }
    withUpgradePeers(serverDriver = driver) { peers ->
      val attempt = async { runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) } }
      driver.listenerStarted.await()
      peers.forgetServerPairing()
      peers.server.awaitClosed()
      blocked.complete(Unit)
      prepared.await()
      assertTrue(attempt.await().isFailure)
      assertTrue(peers.server.links.value.isEmpty())
      awaitUpgrade { driver.openLeases.get() == 0 }
    }
  }

  @Test
  fun b6ReadyConfirmationFailureBeforeVersusAfterDelivery() = runBlocking {
    for (afterDelivery in listOf(false, true)) {
      val clock = AtomicLong()
      val writes = AtomicInteger()
      val fault: suspend (Boolean, ByteArray) -> Unit = { client, record ->
        if (!client && RecordCodec.hasUpgradeFlag(record) && writes.incrementAndGet() == 4) {
          throw IOException("fixture READY_ACK confirmation write interrupted")
        }
      }
      withUpgradePeers(
        clock = clock::get,
        beforeOldSend = if (afterDelivery) { _, _ -> } else fault,
        afterOldSend = if (afterDelivery) fault else { _, _ -> },
      ) { peers ->
        val attempt = runCatching { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER)) }
        if (afterDelivery) {
          assertTrue(attempt.isSuccess)
          assertEquals(1, ping(peers.client))
          assertEquals(2, ping(peers.server))
        } else {
          assertTrue(attempt.isFailure)
          peers.client.awaitClosed()
          awaitUpgrade { peers.server.upgradeState == UpgradeConnectionState.Suspended }
          assertEquals(0, peers.clientDriver.dials.get())
          clock.set(45_000)
          peers.server.tcpUpgrade().checkDeadline()
          peers.server.awaitClosed()
        }
      }
    }
  }

  @Test
  fun b6LateTerminalAndObsoleteDeadlineDoNotUndoTheCommittedRoute() = runBlocking {
    val clock = AtomicLong()
    withUpgradePeers(clock = clock::get) { peers ->
      val published = peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER))
      val (peer, driver) = peers.client to peers.clientDriver
      val salts = checkNotNull(driver.nonce) + checkNotNull(driver.salt)
      val key = peer.session.keys.linkKey(Direction.C2S, PeerConnection.LABEL_TCP, salts)
      val id = UpgradeCodecV1.decode(RecordCodec.open(key, listOf(driver.sent.first()))).upgradeId
      val terminal = upgradeMessage(UpgradeOpcode.ABORT, id, UpgradeTag.REASON to upgradeShort(11))
      peer.queueUpgrade(peer.upgradeRoutes().single(), UpgradeCodecV1.encode(terminal)).await()
      clock.set(60_000)
      peers.client.tcpUpgrade().checkDeadline()
      peers.server.tcpUpgrade().checkDeadline()
      assertEquals(published, peer.upgradeRoutes().single().route)
      assertEquals(1, ping(peer))
      assertEquals(2, ping(peers.server))
    }
  }

  @Test
  fun b2ControlProofOnWrongInstanceClosesOnlyThatInstance() = runBlocking {
    val candidateStarted = CompletableDeferred<Unit>()
    val release = CompletableDeferred<Unit>()
    val driver = LoopbackUpgradeDriver().also {
      it.beforeSend = { index, _ ->
        if (index == 1) {
          candidateStarted.complete(Unit)
          release.await()
        }
      }
    }
    withUpgradePeers(clientDriver = driver) { peers ->
      val (left, right) = FakeLink.duplex()
      val salt = ByteArray(32) { 17 }
      val primary = peers.client.upgradeRoutes().single()
      val other = peers.client.attach(left, peers.client.session.linkCipher("bound-elsewhere", salt, 247))
      peers.server.attach(right, peers.server.session.linkCipher("bound-elsewhere", salt, 247))
      val secondary = peers.client.upgradeRoutes().single { it !== primary }
      val attempt = async { peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER), primary.route) }
      candidateStarted.await()
      val candidateSalt = checkNotNull(driver.nonce) + checkNotNull(driver.salt)
      val key = peers.client.session.keys.linkKey(Direction.C2S, PeerConnection.LABEL_TCP, candidateSalt)
      val id = UpgradeCodecV1.decode(RecordCodec.open(key, listOf(driver.sent.first()))).upgradeId
      val proof = upgradeMessage(
        UpgradeOpcode.PROBE, id, UpgradeTag.NONCE to ByteArray(16), UpgradeTag.PHASE to byteArrayOf(1),
      )
      runCatching { peers.client.queueUpgrade(secondary, UpgradeCodecV1.encode(proof)).await() }
      withTimeout(5000) { other.join() }
      assertTrue(peers.client.upgradeRoutes().single() === primary)
      release.complete(Unit)
      attempt.await()
      assertEquals(1, ping(peers.client))
    }
  }

  @Test
  fun b6IdenticalControlFlightsResealedOnTheirOriginalRoutesAreIdempotent() = runBlocking {
    val oldKinds = ConcurrentHashMap.newKeySet<String>()
    val candidateKinds = ConcurrentHashMap.newKeySet<String>()
    val clientDriver = LoopbackUpgradeDriver()
    val serverDriver = LoopbackUpgradeDriver()
    var fixture: UpgradeTestPeers? = null
    withUpgradePeers(clientDriver = clientDriver, serverDriver = serverDriver, afterOldSend = { client, bytes ->
      val peers = fixture
      if (peers != null && RecordCodec.hasUpgradeFlag(bytes)) {
        val peer = if (client) peers.client else peers.server
        val key = peer.session.keys.directionKey(if (client) Direction.C2S else Direction.S2C)
        val plaintext = RecordCodec.open(key, listOf(bytes))
        val message = UpgradeCodecV1.decode(plaintext)
        val old = peer.upgradeRoutes().firstOrNull { it.route.generation == 0L }
        if (old != null && oldKinds.add(flight(message))) peer.queueUpgrade(old, plaintext)
      }
    }) { peers ->
      fixture = peers
      clientDriver.decorate = { link, salt -> duplicateCandidate(peers.client, link, salt, candidateKinds) }
      serverDriver.decorate = { link, salt -> duplicateCandidate(peers.server, link, salt, candidateKinds) }
      peers.client.tcpUpgrade().request(lan(UpgradeListener.RESPONDER))
      assertEquals(1, ping(peers.client))
      assertEquals(2, ping(peers.server))
      assertTrue(oldKinds.containsAll(listOf("PROPOSE", "ACCEPT", "READY", "READY_ACK/0", "READY_ACK/1")))
      assertTrue(
        candidateKinds.containsAll(listOf("ATTACH/0", "ATTACH/1", "PROBE/0", "PROBE/1", "COMMIT/0", "COMMIT/1")),
      )
      assertEquals(1, serverDriver.listeners.get())
      assertEquals(1, clientDriver.dials.get())
    }
  }

  private fun duplicateCandidate(
    peer: PeerConnection<BinaryFrame>,
    link: RecordLink,
    salts: ByteArray,
    kinds: MutableSet<String>,
  ): RecordLink = object : RecordLink by link {
    private var next = 1
    private val key = peer.session.keys.linkKey(
      if (peer.session.initiator) Direction.C2S else Direction.S2C, PeerConnection.LABEL_TCP, salts,
    )

    override suspend fun send(record: ByteArray) {
      val header = RecordCodec.parse(record).header
      val plaintext = RecordCodec.open(key, listOf(record))
      val duplicate = RecordCodec.hasUpgradeFlag(record) && kinds.add(flight(UpgradeCodecV1.decode(plaintext)))
      repeat(if (duplicate) 2 else 1) {
        RecordCodec.seal(key, header.copy(messageId = next++), plaintext, 4096).forEach { link.send(it) }
      }
    }
  }

  private fun flight(message: UpgradeMessage): String {
    val phase = message[UpgradeTag.PHASE] ?: return message.opcode.name
    return "${message.opcode.name}/${phase.single()}"
  }

  private fun addBle(peer: PeerConnection<BinaryFrame>, link: RecordLink, salt: ByteArray) {
    val cipher = peer.session.linkCipher("fixture-ble", salt, link.maxRecordBytes)
    peer.attach(link, cipher, LinkMedium.BLE, LinkCarrier.BLE_RECORD)
  }

  private fun labelLan(link: RecordLink): RecordLink = object : RecordLink by link {
    override val label = PeerConnection.LABEL_LAN
  }

  private enum class CandidateFault(val recordNumber: Int) {
    Binding(1), Business(1), Role(1), ProbeEcho(3),
  }

  private fun mutateCandidate(
    peer: PeerConnection<BinaryFrame>,
    driver: LoopbackUpgradeDriver,
    record: ByteArray,
    fault: CandidateFault,
  ): ByteArray {
    val salts = checkNotNull(driver.nonce) + checkNotNull(driver.salt)
    val key = peer.session.keys.linkKey(Direction.C2S, PeerConnection.LABEL_TCP, salts)
    val header = RecordCodec.parse(record).header
    val bytes = RecordCodec.open(key, listOf(record))
    val payload = when (fault) {
      CandidateFault.Business -> DefaultBinaryWireCodec.encodeFrame(BinaryFrame(TEST_NOTICE))
      CandidateFault.Role -> bytes.also { it[it.lastIndex] = 1 }
      CandidateFault.Binding, CandidateFault.ProbeEcho -> bytes.also {
        it[23] = (it[23].toInt() xor 1).toByte()
      }
    }
    val target = if (fault == CandidateFault.Business) {
      header.copy(flags = RecordCodec.FLAG_ENCRYPTED, streamId = 0)
    } else header
    return RecordCodec.seal(key, target, payload, 4096).single()
  }

  private fun lan(listener: UpgradeListener) = TcpUpgradePlan(TcpUpgradeMode.LAN, listener)
}
