package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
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
import java.util.concurrent.atomic.AtomicInteger

class TcpUpgradeControlTest {
  @Before
  fun worker() = reportUpgradeWorker()

  @Test
  fun largeReceiverEnforcesTheRemoteBudgetForFragmentedOldControl() = runBlocking {
    val reply = CompletableDeferred<UpgradeMessage>()
    var peer: PeerConnection<BinaryFrame>? = null
    withUpgradePeers(oldTcp = true, serverRecordBytes = SMALL_RECORD, afterOldSend = { fromClient, record ->
      val client = peer
      if (fromClient && client != null && RecordCodec.hasUpgradeFlag(record)) {
        val key = client.session.keys.directionKey(Direction.C2S)
        reply.complete(UpgradeCodecV1.decode(RecordCodec.open(key, listOf(record))))
      }
    }) { peers ->
      peer = peers.client
      awaitUpgrade { peers.client.allowsTickets() }
      val clientRoute = peers.client.upgradeRoutes().single()
      val serverRoute = peers.server.upgradeRoutes().single()
      assertTrue(clientRoute.cipher.maxFrameBytes > budget)
      assertEquals(budget, serverRoute.cipher.maxFrameBytes)
      val key = peers.server.session.keys.directionKey(Direction.S2C)
      for (offset in 0..1) {
        val future = upgradeMessage(UpgradeOpcode.ACCEPT, ByteArray(16) { (offset + 1).toByte() },
          UpgradeTag.DIGEST to ByteArray(32))
        val header = RecordCodec.Header(
          flags = RecordCodec.UPGRADE_FLAGS, keyId = 0, sessionId = peers.server.session.sessionId,
          streamId = 0, messageId = 10_000 + offset,
        )
        RecordCodec.seal(key, header, padded(future, budget + offset), ProtocolSession.fragmentBody(SMALL_RECORD) + 1)
          .forEach { serverRoute.link.send(it) }
        if (offset == 0) {
          val rejection = withTimeout(5000) { reply.await() }
          assertEquals(UpgradeOpcode.ABORT, rejection.opcode)
          assertEquals(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, rejection.reason())
          assertTrue(peers.client.isOpen)
        }
      }
      withTimeout(5000) { peers.client.awaitClosed() }
      assertTrue(checkNotNull(clientRoute.reason).contains("exceed budget"))
      assertEquals(0, peers.serverDriver.listeners.get())
    }
  }

  @Test
  fun candidateUsesTheSameNegotiatedControlBudget() = runBlocking {
    for (offset in 0..1) {
      val dialer = LoopbackUpgradeDriver()
      withUpgradePeers(clientDriver = dialer, oldTcp = true, serverRecordBytes = SMALL_RECORD) { peers ->
        dialer.mutate = { index, record ->
          if (index != 1) record else {
            val salt = checkNotNull(dialer.nonce) + checkNotNull(dialer.salt)
            val key = peers.client.session.keys.linkKey(Direction.C2S, PeerConnection.LABEL_TCP, salt)
            val message = UpgradeCodecV1.decode(RecordCodec.open(key, listOf(record)))
            val header = RecordCodec.parse(record).header
            RecordCodec.seal(key, header, padded(message, budget + offset), 16_384).single()
          }
        }
        val result = runCatching { peers.client.tcpUpgrade().request(plan) }
        if (offset == 0) assertEquals(1L, result.getOrThrow().generation)
        else {
          assertTrue(result.isFailure)
          assertEquals(0L, peers.server.upgradeRoutes().single().route.generation)
        }
        assertEquals(1, ping(peers.client))
      }
    }
  }

  @Test
  fun terminalDirectionAndPhaseAreCheckedWithoutTerminalReplies() = runBlocking {
    for (accepted in listOf(false, true)) {
      for (opcode in listOf(UpgradeOpcode.REJECT, UpgradeOpcode.ABORT)) {
        val proposal = CompletableDeferred<UpgradeMessage>()
        val replies = AtomicInteger()
        var client: PeerConnection<BinaryFrame>? = null
        var server: PeerConnection<BinaryFrame>? = null
        val listener = LoopbackUpgradeDriver().also { it.listenGate = CompletableDeferred() }
        withUpgradePeers(
          serverDriver = listener,
          dropOldSend = { fromClient, record ->
            !fromClient && !accepted && RecordCodec.hasUpgradeFlag(record) && server?.let {
              control(it, Direction.S2C, record).opcode == UpgradeOpcode.ACCEPT
            } == true
          },
          afterOldSend = { fromClient, record ->
            if (fromClient && RecordCodec.hasUpgradeFlag(record)) client?.let {
              val message = control(it, Direction.C2S, record)
              if (message.opcode == UpgradeOpcode.PROPOSE) proposal.complete(message)
              if (isTerminal(message.opcode)) replies.incrementAndGet()
            }
          },
        ) { peers ->
          client = peers.client
          server = peers.server
          val result = async { runCatching { peers.client.tcpUpgrade().request(plan) } }
          listener.listenerStarted.await()
          val id = proposal.await().upgradeId
          val frame = upgradeMessage(opcode, id, UpgradeTag.REASON to upgradeShort(11))
          val route = peers.server.upgradeRoutes().single()
          repeat(2) { peers.server.queueUpgrade(route, UpgradeCodecV1.encode(frame)).await() }
          val error = result.await().exceptionOrNull() as TransportException
          val expected = if (accepted == (opcode == UpgradeOpcode.ABORT)) TransportErrorCode.ERROR_CANCELLED
          else TransportErrorCode.ERROR_PROTOCOL_MISMATCH
          assertEquals(expected, error.code)
          assertEquals(1, ping(peers.client))
          assertEquals(0, replies.get())
          assertEquals(0, peers.clientDriver.dials.get())
          assertFalse(peers.serverNotice.isCompleted)
        }
      }
    }
  }

  private fun control(peer: PeerConnection<BinaryFrame>, direction: Direction, record: ByteArray): UpgradeMessage =
    UpgradeCodecV1.decode(RecordCodec.open(peer.session.keys.directionKey(direction), listOf(record)))

  private fun padded(message: UpgradeMessage, size: Int): ByteArray {
    val padding = ByteArray(size - UpgradeCodecV1.encode(message).size - 3)
    return UpgradeCodecV1.encode(UpgradeMessage(message.opcode, message.upgradeId, message.fields + (0x80 to padding)))
  }

  private companion object {
    const val SMALL_RECORD = 144
    val budget = ProtocolSession.fragmentBody(SMALL_RECORD) * RecordCodec.MAX_FRAGMENTS - RecordCodec.TAG_BYTES
    val plan = TcpUpgradePlan(TcpUpgradeMode.LAN, UpgradeListener.RESPONDER)
  }
}
