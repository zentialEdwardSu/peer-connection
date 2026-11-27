package com.betterhv.transport.core.session

import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.HelloData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.TransportErrorCode
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class HandshakeEngineTest {
  private val psk = ByteArray(SessionKeys.KEY_BYTES) { (it * 3 + 1).toByte() }
  private val keyId = SessionKeys.keyId(psk)
  private val pairing = PairingKey("tablet-id", psk)
  private val now = 1_700_000_000_000L
  private val randomCounter = AtomicInteger(1)
  private val randomBytes: (Int) -> ByteArray = { size ->
    ByteArray(size) { randomCounter.getAndIncrement().toByte() }
  }

  private val clientCapabilities = TransportCapabilities(transports = 3, maxStreams = 8, maxRecordBytes = 65536,
    features = 9, extraCapabilities = byteArrayOf(1))
  private val serverCapabilities = TransportCapabilities(transports = 1, maxStreams = 4, maxRecordBytes = 32768,
    features = 24, extraCapabilities = byteArrayOf(2))
  private val request = byteArrayOf(2, 3)
  private val responsePayload = byteArrayOf(5, 6)

  private fun client(clock: () -> Long = { now }) = ClientHandshake(
    pairingKey = psk,
    deviceId = pairing.deviceId,
    capabilities = clientCapabilities,
    codec = DefaultBinaryWireCodec,
    requestPayload = request,
    clock = clock,
    randomBytes = randomBytes,
  )

  private fun server(clock: () -> Long = { now }, guard: HandshakeReplayGuard = HandshakeReplayGuard()) =
    ServerHandshake(
      pairings = PairingKeyStore { id -> if (id == keyId) pairing else null },
      capabilities = serverCapabilities,
      codec = DefaultBinaryWireCodec,
      offersForRequest = { listOf(responsePayload) },
      replayGuard = guard,
      clock = clock,
      randomBytes = randomBytes,
    )

  @Test
  fun oneRoundTripEstablishesMatchingKeysAndNegotiatedLimits() {
    val client = client()
    val helloRecords = client.start()
    val (replyRecords, serverSession) = server().accept(helloRecords)
    val clientSession = client.complete(replyRecords)

    assertArrayEquals(serverSession.sessionId, clientSession.sessionId)
    assertArrayEquals(
      serverSession.keys.directionKey(Direction.C2S),
      clientSession.keys.directionKey(Direction.C2S),
    )
    assertArrayEquals(
      serverSession.keys.directionKey(Direction.S2C),
      clientSession.keys.directionKey(Direction.S2C),
    )
    assertEquals(1, clientSession.offersPayload.size)
    assertArrayEquals(responsePayload, clientSession.offersPayload.single())
    assertArrayEquals(request, serverSession.clientHello.requestPayload)
    assertArrayEquals(byteArrayOf(2), clientSession.serverHello.capabilities.extraCapabilities)
    assertEquals(1, clientSession.capabilities.transports)
    assertEquals(4, clientSession.capabilities.maxStreams)
    assertEquals(32 * 1024, clientSession.capabilities.maxRecordBytes)
    assertEquals(8, clientSession.capabilities.features)
    assertEquals(4, clientSession.serverHello.major)
    assertEquals(0, clientSession.serverHello.minor)
  }

  @Test
  fun unknownKeyIdIsRejectedBeforeAnySessionExists() {
    val server = ServerHandshake(
      pairings = PairingKeyStore { null },
      capabilities = serverCapabilities,
      codec = DefaultBinaryWireCodec,
      clock = { now },
      randomBytes = randomBytes,
    )
    val records = client().start()
    assertHandshakeError(TransportErrorCode.ERROR_UNKNOWN_PAIRING) { server.accept(records) }
  }

  @Test
  fun aHelloForAnotherDeviceIsRejected() {
    val other = PairingKey("someone-else", psk)
    val server = ServerHandshake(
      pairings = PairingKeyStore { other },
      capabilities = serverCapabilities,
      codec = DefaultBinaryWireCodec,
      clock = { now },
      randomBytes = randomBytes,
    )
    val records = client().start()
    assertHandshakeError(TransportErrorCode.ERROR_AUTHENTICATION_FAILED) { server.accept(records) }
  }

  @Test
  fun tamperedHelloIsRejected() {
    val records = client().start().toMutableList()
    val tampered = records[0].copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
    records[0] = tampered
    assertHandshakeError(TransportErrorCode.ERROR_AUTHENTICATION_FAILED) { server().accept(records) }
  }

  @Test
  fun aReplayedHelloIsRejectedByTheSameGuard() {
    val guard = HandshakeReplayGuard()
    val records = client().start()
    server(guard = guard).accept(records)
    assertHandshakeError(TransportErrorCode.ERROR_REPLAY_REJECTED) { server(guard = guard).accept(records) }
  }

  @Test
  fun clockSkewIsReportedAsRetryable() {
    val skewed = client(clock = { now - 10 * 60_000 }).start()
    val error = assertHandshakeError(TransportErrorCode.ERROR_CLOCK_SKEW) { server().accept(skewed) }
    assertTrue(error.retryable)
  }

  @Test
  fun tamperedReplyIsRejectedByTheClient() {
    val client = client()
    val helloRecords = client.start()
    val (replyRecords, _) = server().accept(helloRecords)
    val tampered = replyRecords.toMutableList()
    tampered[0] = tampered[0].copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
    assertHandshakeError(TransportErrorCode.ERROR_AUTHENTICATION_FAILED) { client.complete(tampered) }
  }

  @Test
  fun majorMismatchIsRejectedBeforeTheReplayWindow() {
    val nonce = ByteArray(SessionKeys.NONCE_BYTES) { 9 }
    val hello = HelloData.Client(5, 0, 0, pairing.deviceId, now, clientCapabilities, request)
    val header = RecordCodec.Header(
      RecordCodec.FLAG_ENCRYPTED or RecordCodec.FLAG_HELLO,
      keyId,
      0,
      0,
      1,
    )
    val records = RecordCodec.seal(
      SessionKeys.helloKey(psk, keyId, nonce),
      header,
      DefaultBinaryWireCodec.encodeClientHello(hello),
      256,
      nonce,
    )
    assertHandshakeError(TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL) { server().accept(records) }
  }

  private fun assertHandshakeError(expected: TransportErrorCode, block: () -> Unit): HandshakeException {
    val error = runCatching(block).exceptionOrNull()
    if (error !is HandshakeException) {
      throw AssertionError("Expected HandshakeException $expected, got ${error ?: "success"}")
    }
    assertEquals(expected, error.code)
    return error
  }
}
