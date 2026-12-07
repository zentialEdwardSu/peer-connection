package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportErrorCode.ERROR_BUSY
import com.betterhv.transport.core.TransportErrorCode.ERROR_CANCELLED
import com.betterhv.transport.core.TransportErrorCode.ERROR_INVALID_ENDPOINT
import com.betterhv.transport.core.TransportErrorCode.ERROR_PROTOCOL_MISMATCH
import com.betterhv.transport.core.TransportErrorCode.ERROR_RESOURCE_EXHAUSTED
import com.betterhv.transport.core.TransportErrorCode.ERROR_UNSUPPORTED_MODE
import com.betterhv.transport.core.TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.UpgradeOptions
import com.betterhv.transport.core.UpgradeProfile
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.TransportCapabilities
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class UpgradeControlTest {
  private val cipher = LinkCipher(9, ByteArray(32) { 1 }, ByteArray(32) { 1 }, 96)

  @Test
  fun a4CapsAndResealedProposalsHaveBoundedDeterministicRejections() {
    val profile = UpgradeProfile.create("s", "c", UpgradeOptions())
    val initiator = UpgradeControl(profile, 8192, initiator = true)
    val responder = UpgradeControl(profile, 8192, initiator = false)
    val offer = checkNotNull(initiator.start(cipher))
    val answer = checkNotNull(responder.start(cipher))
    assertNull(initiator.start(cipher))
    assertNull(responder.start(cipher))
    assertNull(initiator.receive(answer, cipher))
    assertNull(responder.receive(offer, cipher))
    assertNull(responder.receive(offer, cipher))
    assertTrue(responder.allowsTickets())
    val message = proposal(1, 128)
    val bytes = UpgradeCodecV1.encode(message)
    val sent = cipher.seal(0, bytes, RecordCodec.UPGRADE_FLAGS).single()
    val sentAgain = cipher.seal(0, bytes, RecordCodec.UPGRADE_FLAGS).single()
    val first = checkNotNull(responder.receive(checkNotNull(cipher.openRecord(sent, 8192)).plaintext, cipher))
    val second = checkNotNull(responder.receive(checkNotNull(cipher.openRecord(sentAgain, 8192)).plaintext, cipher))
    assertArrayEquals(first, second)
    assertEquals(ERROR_UNSUPPORTED_MODE, UpgradeCodecV1.decode(first).reason())
    assertEquals(ERROR_PROTOCOL_MISMATCH, rejection(responder, proposal(1, 129)))
    for (number in 2..256) assertEquals(ERROR_UNSUPPORTED_MODE, rejection(responder, proposal(number, 128)))
    assertEquals(ERROR_RESOURCE_EXHAUSTED, rejection(responder, proposal(257, 128)))
    assertEquals(ERROR_UNSUPPORTED_MODE, rejection(responder, message))
    assertEquals(ERROR_UNSUPPORTED_MODE, rejection(initiator, message))
    val stale = upgradeMessage(UpgradeOpcode.ACCEPT, id(1), UpgradeTag.DIGEST to ByteArray(32))
    assertNull(responder.receive(UpgradeCodecV1.encode(stale), cipher))
    val changed = UpgradeProfile.create("other", "c", UpgradeOptions())
    val changedCaps = UpgradeControl(changed, 8192, true).start(cipher)
    val conflict = assertThrows(TransportException::class.java) {
      responder.receive(checkNotNull(changedCaps), cipher)
    }
    assertEquals(ERROR_PROTOCOL_MISMATCH, conflict.code)
  }

  @Test
  fun a4OriginalInitiatorWinsInEitherArrivalOrderAndStaleEventsCannotRevive() {
    val own = id(1)
    val peer = id(2)
    val bytes = byteArrayOf(1)
    for (localFirst in listOf(false, true)) {
      val initiating = UpgradeProposals(initiator = true)
      val responding = UpgradeProposals(initiator = false)
      for ((ledger, firstIsLocal) in listOf(initiating to localFirst, responding to !localFirst)) {
        val first = if (firstIsLocal == (ledger === initiating)) own else peer
        val next = if (first.contentEquals(own)) peer else own
        assertNull(ledger.propose(first, bytes, local = firstIsLocal))
        ledger.propose(next, bytes, local = !firstIsLocal)
        val winnerLocal = ledger === initiating
        assertTrue(ledger.isActive(own, winnerLocal))
        assertFalse(ledger.finish(peer, !winnerLocal, ERROR_CANCELLED))
        assertEquals(ERROR_BUSY, ledger.propose(peer, bytes, !winnerLocal))
        assertEquals(ERROR_PROTOCOL_MISMATCH, ledger.propose(peer, byteArrayOf(2), !winnerLocal))
        assertTrue(ledger.finish(own, winnerLocal, ERROR_CANCELLED))
        assertEquals(ERROR_CANCELLED, ledger.propose(own, bytes, winnerLocal))
        assertFalse(ledger.isActive(own, winnerLocal))
      }
    }
    val collision = UpgradeProposals(true)
    assertNull(collision.propose(own, bytes, true))
    assertEquals(ERROR_BUSY, collision.propose(own, bytes, false))
    assertFalse(collision.isActive(own, true))
    assertEquals(ERROR_BUSY, collision.propose(own, bytes, true))
    assertNotNull(UpgradeProposals(false).rejectRemote(own, bytes, ERROR_UNSUPPORTED_MODE))
  }

  @Test
  fun p4RecoverableControlErrorsKeepTheAuthenticatedRpcChain() = runBlocking {
    println("Test JVM PID ${ProcessHandle.current().pid()}")
    val codec = DefaultBinaryWireCodec
    val psk = ByteArray(32) { 6 }
    val errors = Channel<String>(Channel.UNLIMITED)
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "server"
      override val commands = CommandRegistry<BinaryFrame>()
      override fun capabilities() = TransportCapabilities()
      override fun pairings() = PairingKeyStore { PairingKey("client", psk) }
      override fun log(message: String) {
        check(errors.trySend(message).isSuccess)
      }
    }
    val config = TransportConfig(minorMax = 1)
    val runtime = TransportRuntime(config, "s", "c")
    val (left, right) = recordingLinks()
    val hello = ClientHandshake(
      psk, "client", TransportCapabilities(features = FEATURE_LINK_UPGRADE), codec, config = config,
    )
    // Prepare the first flight before starting the server's receive timer, including on a cold JVM.
    val firstFlight = hello.start()
    runtime.newServer(this, codec, host, 0, 0).use { server ->
      val accepting = server.accept(right)
      val flights = ControlFlights(left, codec, config)
      stage("send ClientHello") { flights.send(firstFlight) }
      val handshake = stage("receive ServerHello", 15_000) { hello.complete(flights.receiveHello()) }
      assertEquals(FEATURE_LINK_UPGRADE, handshake.serverHello.acceptedFeatures and FEATURE_LINK_UPGRADE)
      stage("activate authenticated link", 15_000) { accepting.join() }
      val session = ProtocolSession(
        "server", SessionKeys.sessionIdLong(handshake.sessionId), handshake.keys,
        handshake.capabilities, true, config,
      )
      val cipher = session.handshakeLinkCipher(left.maxRecordBytes)
      stage("exchange CAPS") {
        val profile = UpgradeProfile.create("s", "c", UpgradeOptions())
        val caps = checkNotNull(UpgradeControl(profile, 8192, true).start(cipher))
        sendControl(left, cipher, caps)
        assertEquals(UpgradeOpcode.CAPS, UpgradeCodecV1.decode(readRecord(left, cipher).plaintext).opcode)
      }

      checkCorrelatedResponses(left, cipher)
      checkTerminalValidation(left, cipher, errors)

      stage("RPC response without a terminal reply on the same link") {
        cipher.seal(1, codec.encodeFrame(codec.pingFrame(123))).forEach { left.send(it) }
        val rpc = readRecord(left, cipher)
        assertEquals(1, rpc.streamId)
        assertFalse(rpc.isUpgrade)
        assertTrue(codec.isPing(codec.decodeFrame(rpc.plaintext)))
        assertTrue(errors.tryReceive().isFailure)
      }

      stage("uncorrelated malformed envelope closes the link") {
        val uncorrelated = UpgradeCodecV1.encode(proposal(4, 128)).also { it[19] = 0 }
        sendControl(left, cipher, uncorrelated)
        assertNull(left.receive())
      }
    }
  }

  private suspend fun checkCorrelatedResponses(link: RecordLink, cipher: LinkCipher) {
    stage("correlated PROPOSE rejections") {
      val invalidMode = UpgradeCodecV1.encode(proposal(1, 128)).also { it[28] = 99 }
      sendControl(link, cipher, invalidMode)
      assertTerminal(readRecord(link, cipher), UpgradeOpcode.REJECT, 1, ERROR_UNSUPPORTED_MODE)
      val requiredUnknown = UpgradeCodecV1.encode(proposal(2, 128))
      requiredUnknown[requiredUnknown.size - 3] = 0x16
      sendControl(link, cipher, requiredUnknown)
      assertTerminal(readRecord(link, cipher), UpgradeOpcode.REJECT, 2, ERROR_UNSUPPORTED_PROTOCOL)
    }

    stage("stale and unexpected flights") {
      val old = upgradeMessage(UpgradeOpcode.ACCEPT, id(1), UpgradeTag.DIGEST to ByteArray(32))
      sendControl(link, cipher, UpgradeCodecV1.encode(old))
      val stray = upgradeMessage(UpgradeOpcode.ACCEPT, id(3), UpgradeTag.DIGEST to ByteArray(32))
      sendControl(link, cipher, UpgradeCodecV1.encode(stray))
      assertTerminal(readRecord(link, cipher), UpgradeOpcode.ABORT, 3, ERROR_PROTOCOL_MISMATCH)
      sendControl(link, cipher, UpgradeCodecV1.encode(stray))
      val unknownOpcode = UpgradeCodecV1.encode(proposal(5, 128)).also { it[1] = 0x7f }
      sendControl(link, cipher, unknownOpcode)
      assertTerminal(readRecord(link, cipher), UpgradeOpcode.ABORT, 5, ERROR_UNSUPPORTED_PROTOCOL)
      val invalidReady = upgradeMessage(
        UpgradeOpcode.READY, id(6), UpgradeTag.ADDR to byteArrayOf(127, 0, 0, 1),
        UpgradeTag.PORT to upgradeShort(1), UpgradeTag.NONCE to ByteArray(16),
      )
      val badEndpoint = UpgradeCodecV1.encode(invalidReady).also { it[31] = 0 }
      sendControl(link, cipher, badEndpoint)
      assertTerminal(readRecord(link, cipher), UpgradeOpcode.ABORT, 6, ERROR_INVALID_ENDPOINT)
    }
  }

  private suspend fun checkTerminalValidation(link: RecordLink, cipher: LinkCipher, errors: Channel<String>) {
    stage("local invalid terminal diagnostics") {
      val valid = upgradeMessage(UpgradeOpcode.ABORT, id(3), UpgradeTag.REASON to upgradeShort(14))
      repeat(2) { sendControl(link, cipher, UpgradeCodecV1.encode(valid)) }
      val invalid = listOf(
        UpgradeOpcode.REJECT to byteArrayOf(), // Missing reason.
        UpgradeOpcode.ABORT to byteArrayOf(17, 0, 1, 14), // Reason encoded with one byte.
        UpgradeOpcode.TIMEOUT to byteArrayOf(17, 0, 2, 0, 14), // TIMEOUT only accepts code 6.
      )
      for ((opcode, body) in invalid) {
        val frame = ByteBuffer.allocate(20 + body.size)
          .put(1).put(opcode.wireCode.toByte()).put(id(7)).putShort(body.size.toShort()).put(body).array()
        sendControl(link, cipher, frame)
        assertEquals("Invalid upgrade ${opcode.name} (code 14)", errors.receive())
      }
    }
  }

  private suspend fun <T> stage(name: String, timeoutMillis: Long = 5000, block: suspend () -> T): T =
    try {
      withTimeout(timeoutMillis) { block() }.also { println("PASS $name") }
    } catch (error: TimeoutCancellationException) {
      throw AssertionError("Timed out during $name", error)
    }

  private suspend fun sendControl(link: RecordLink, cipher: LinkCipher, bytes: ByteArray) {
    cipher.seal(0, bytes, RecordCodec.UPGRADE_FLAGS).forEach { link.send(it) }
  }

  private suspend fun readRecord(link: RecordLink, cipher: LinkCipher): InboundRecord {
    while (true) cipher.openRecord(checkNotNull(link.receive()), 8192)?.let { return it }
  }

  private fun assertTerminal(
    record: InboundRecord,
    opcode: UpgradeOpcode,
    number: Int,
    reason: TransportErrorCode,
  ) {
    assertTrue(record.isUpgrade)
    val message = UpgradeCodecV1.decode(record.plaintext)
    assertEquals(opcode, message.opcode)
    assertArrayEquals(id(number), message.upgradeId)
    assertEquals(reason, message.reason())
  }

  private fun rejection(control: UpgradeControl, message: UpgradeMessage): TransportErrorCode =
    UpgradeCodecV1.decode(checkNotNull(control.receive(UpgradeCodecV1.encode(message), cipher))).reason()

  private fun proposal(number: Int, extension: Int): UpgradeMessage = UpgradeMessage(
    UpgradeOpcode.PROPOSE, id(number),
    mapOf(6 to upgradeShort(45_000), 7 to byteArrayOf(1), 8 to byteArrayOf(1),
      9 to byteArrayOf(1), extension to byteArrayOf()),
  )

  private fun id(number: Int): ByteArray = ByteBuffer.allocate(16).putInt(12, number).array()
}
