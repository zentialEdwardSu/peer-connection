package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportErrorCode.ERROR_AUTHENTICATION_FAILED
import com.betterhv.transport.core.TransportErrorCode.ERROR_INTEGRITY_FAILED
import com.betterhv.transport.core.TransportErrorCode.ERROR_MESSAGE_TOO_LARGE
import com.betterhv.transport.core.TransportErrorCode.ERROR_PROTOCOL_MISMATCH
import com.betterhv.transport.core.TransportErrorCode.ERROR_REPLAY_REJECTED
import com.betterhv.transport.core.UpgradeOptions
import com.betterhv.transport.core.UpgradeProfile
import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class UpgradeRecordTest {
  private val key = ByteArray(32) { 1 }
  private val body = ByteArray(80) { it.toByte() }

  @Test
  fun a3RealAeadFragmentOrderRouteFlagsAndReplay() {
    val writer = linkCipher()
    val reader = linkCipher()
    val parts = writer.seal(0, body, RecordCodec.UPGRADE_FLAGS)
    assertTrue(parts.size > 1)
    for (fragment in parts.dropLast(1)) assertNull(reader.openRecord(fragment, 8192))
    val complete = checkNotNull(reader.openRecord(parts.last(), 8192))
    assertArrayEquals(body, complete.plaintext)
    assertTrue(complete.isUpgrade)
    assertError(ERROR_REPLAY_REJECTED) { reader.openRecord(parts.first(), 8192) }
    assertError(ERROR_REPLAY_REJECTED) { linkCipher().openRecord(parts.last(), 8192) }
    assertError(ERROR_PROTOCOL_MISMATCH) { linkCipher().open(parts.first()) }
    assertError(ERROR_MESSAGE_TOO_LARGE) { linkCipher().openRecord(parts.first(), 20) }
    val small = writer.seal(0, byteArrayOf(5), RecordCodec.UPGRADE_FLAGS).single()
    assertTrue(checkNotNull(reader.openRecord(small, 8192)).isUpgrade)
    val badTag = small.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
    assertError(ERROR_INTEGRITY_FAILED) { linkCipher().openRecord(badTag, 8192) }
    val differentHeader = parts[1].copyOf().also { it[26] = 0; it[27] = 3 }
    val fragmented = linkCipher()
    assertNull(fragmented.openRecord(parts.first(), 8192))
    assertError(ERROR_REPLAY_REJECTED) { fragmented.openRecord(differentHeader, 8192) }
    for (flag in listOf(2, 4, 8, 16, 32)) {
      val mixed = small.copyOf().also { it[3] = (RecordCodec.UPGRADE_FLAGS or flag).toByte() }
      assertError(ERROR_PROTOCOL_MISMATCH) { linkCipher().openRecord(mixed, 8192) }
    }
    val relabeled = writer.seal(0, byteArrayOf(3)).single().also { it[3] = RecordCodec.UPGRADE_FLAGS.toByte() }
    assertError(ERROR_INTEGRITY_FAILED) { linkCipher().openRecord(relabeled, 8192) }
    for (header in listOf(
      RecordCodec.Header(RecordCodec.UPGRADE_FLAGS, 1, 9, 0, 1),
      RecordCodec.Header(RecordCodec.UPGRADE_FLAGS, 0, 9, 1, 1),
    )) {
      assertError(ERROR_PROTOCOL_MISMATCH) {
        linkCipher().openRecord(RecordCodec.seal(key, header, byteArrayOf(3), 48).single(), 8192)
      }
    }
    val foreign = RecordCodec.Header(RecordCodec.UPGRADE_FLAGS, 0, 10, 0, 1)
    assertError(ERROR_AUTHENTICATION_FAILED) {
      linkCipher().openRecord(RecordCodec.seal(key, foreign, byteArrayOf(3), 48).single(), 8192)
    }
  }

  @Test
  fun a3PrivateControlNeverReachesFrameOrPipeHandlers() = runBlocking {
    val decoded = AtomicInteger()
    val called = AtomicInteger()
    val codec = object : WireCodec<BinaryFrame> by DefaultBinaryWireCodec {
      override fun decodeFrame(bytes: ByteArray): BinaryFrame {
        decoded.incrementAndGet()
        return DefaultBinaryWireCodec.decodeFrame(bytes)
      }
    }
    val profile = UpgradeProfile.create("svc", "codec", UpgradeOptions())
    val config = TransportConfig(minorMax = 1)
    val caps = com.betterhv.transport.core.wire.TransportCapabilities(
      features = FEATURE_LINK_UPGRADE or FEATURE_DATA_PIPE,
    )
    val client = ClientHandshake(key, "peer", caps, codec, config = config)
    val server = ServerHandshake(PairingKeyStore { PairingKey("peer", key) }, caps, codec, config = config)
    val flight = server.acceptRegistered(client.start(), null, null, profile)
    val established = flight.session
    val id = SessionKeys.sessionIdLong(established.sessionId)
    for (registered in listOf(false, true)) {
      val session = ProtocolSession("peer", id, established.keys, established.capabilities, false)
      val (local, remote) = recordingLinks()
      PeerConnection(
        session, this, codec, { _, _ -> called.incrementAndGet() },
        onNotification = { called.incrementAndGet() },
        resolvePipeHandler = { { called.incrementAndGet() } },
      ).use { connection ->
        if (registered) connection.installUpgrade(checkNotNull(flight.admission))
        val reader = session.handshakeLinkCipher(local.maxRecordBytes)
        val done = connection.attach(local, reader)
        val writer = ProtocolSession("local", id, session.keys, session.capabilities, true)
          .handshakeLinkCipher(local.maxRecordBytes)
        if (registered) {
          val caps = checkNotNull(UpgradeControl(profile, 8192, true).start(writer))
          writer.seal(0, caps, RecordCodec.UPGRADE_FLAGS).forEach { remote.send(it) }
        }
        writer.seal(0, ByteArray(20), RecordCodec.UPGRADE_FLAGS).forEach { remote.send(it) }
        withTimeout(3000) { done.join() }
        assertEquals(0, decoded.get())
        assertEquals(0, called.get())
      }
    }
  }

  @Test
  fun a3PreauthenticationUpgradeClosesWithoutReply() = runBlocking {
    val (local, remote) = recordingLinks()
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "s"
      override val commands = CommandRegistry<BinaryFrame>()
      override fun capabilities() = com.betterhv.transport.core.wire.TransportCapabilities()
      override fun pairings() = PairingKeyStore { null }
    }
    TransportServer(this, DefaultBinaryWireCodec, host, tcpPort = 0, discoveryPort = 0).use { server ->
      val job = server.accept(local)
      val bytes = linkCipher().seal(0, byteArrayOf(1), RecordCodec.UPGRADE_FLAGS).single()
      remote.send(bytes.also { it[3] = (RecordCodec.UPGRADE_FLAGS or RecordCodec.FLAG_PAIRING).toByte() })
      withTimeout(3000) { job.join() }
      assertTrue(local.sent.isEmpty())
    }
  }

  @Test
  fun p5HandshakeAdmissionCannotInstallOnAnotherSession() = runBlocking {
    val codec = DefaultBinaryWireCodec
    val config = TransportConfig(minorMax = 1)
    val profile = UpgradeProfile.create("svc", "codec", UpgradeOptions())
    val caps = com.betterhv.transport.core.wire.TransportCapabilities(features = FEATURE_LINK_UPGRADE)
    val offer = ClientHandshake(key, "peer", caps, codec, config = config)
    val server = ServerHandshake(PairingKeyStore { PairingKey("peer", key) }, caps, codec, config = config)
    val flight = server.acceptRegistered(offer.start(), null, null, profile)
    val original = flight.session
    val wrongId = if (SessionKeys.sessionIdLong(original.sessionId) == 1L) 2L else 1L
    val foreign = ProtocolSession("peer", wrongId, original.keys, original.capabilities, false)
    PeerConnection(foreign, this, codec, { _, _ -> }).use { connection ->
      assertThrows(IllegalStateException::class.java) { connection.installUpgrade(checkNotNull(flight.admission)) }
    }
    Unit
  }

  private fun linkCipher() = LinkCipher(9, key, key, 48)

  private fun assertError(code: TransportErrorCode, block: () -> Any?) {
    assertEquals(code, assertThrows(RecordCodec.RecordException::class.java) { block() }.code)
  }
}
