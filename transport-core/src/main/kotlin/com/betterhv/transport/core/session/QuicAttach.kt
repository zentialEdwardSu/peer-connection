
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.spi.QuicPeerTrust
import java.nio.ByteBuffer
import java.security.MessageDigest

/** The original authenticated control exchange supplies the exact encoded flights in C/S order. */
internal class QuicAttachTranscript(
  val session: ProtocolSession,
  val service: String,
  val codec: String,
  val trust: QuicPeerTrust,
  id: ByteArray,
  pinC: ByteArray,
  pinS: ByteArray,
  flights: List<ByteArray>,
) {
  val id = id.copyOf()
  private val pins = pinC + pinS
  private val flightHash = sha256(lp(flights))
  private val sessionBytes = SessionKeys.sessionIdBytes(session.sessionId)

  init {
    require(id.size == 16 && pinC.size == 32 && pinS.size == 32 && flights.size == 6)
    require(trust.spkiSha256.contentEquals(if (session.initiator) pinS else pinC))
  }

  fun initiation(challenge: ByteArray): ByteArray = sessionBytes + id + challenge

  fun hash(clientIsInitiator: Boolean, dialer: ByteArray, listener: ByteArray): ByteArray =
    sha256(bytes(clientIsInitiator, dialer, listener))

  fun bytes(clientIsInitiator: Boolean, dialer: ByteArray, listener: ByteArray): ByteArray {
    val profile = lp(listOf(service, codec, trust.alpn).map { it.encodeToByteArray() })
    val prefix = "peer-transport/quic-attach/1".encodeToByteArray() + sessionBytes + id
    return prefix + byteArrayOf(if (clientIsInitiator) 1 else 2) + profile + pins + flightHash + dialer + listener
  }

  fun proof(initiator: Boolean, op: QuicOp, hash: ByteArray): ByteArray {
    val direction = if (initiator) Direction.C2S else Direction.S2C
    val key = session.keys.linkKey(direction, "quic-attach-hmac-v1", id)
    return try {
      TransportCrypto.hmacSha256(key, byteArrayOf(op.value.toByte()) + hash)
    } finally {
      key.fill(0)
    }
  }

  private fun lp(values: List<ByteArray>): ByteArray =
    ByteBuffer.allocate(values.sumOf { it.size + 2 }).apply {
      values.forEach { value ->
        require(value.size <= 65535)
        putShort(value.size.toShort())
        put(value)
      }
    }.array()

  companion object {
    /**
     * Freeze the accepted M1 transcript before handing a candidate its TLS configuration.
     * READY is sent by the physical listener, READY_ACK_0 by the physical dialer.
     */
    fun freeze(session: ProtocolSession, alpn: String, flights: List<ByteArray>): QuicAttachTranscript {
      if (flights.size != 6) quicAuthenticationFailed()
      val messages = flights.map(UpgradeCodecV1::decode)
      val expected = listOf(
        UpgradeOpcode.CAPS, UpgradeOpcode.CAPS, UpgradeOpcode.PROPOSE, UpgradeOpcode.ACCEPT,
        UpgradeOpcode.READY, UpgradeOpcode.READY_ACK,
      )
      if (messages.map { it.opcode } != expected) quicAuthenticationFailed()
      val (capsC, capsS, proposal, accept, ready) = messages
      val ack = messages[5]
      val service = checkNotNull(capsC[UpgradeTag.SERVICE])
      val codec = checkNotNull(capsC[UpgradeTag.CODEC])
      if (listOf(capsC, capsS).any {
          it.number(UpgradeTag.CARRIERS) and 2 == 0 || it.number(UpgradeTag.AUTH) and 2 == 0 ||
            !service.contentEquals(it[UpgradeTag.SERVICE]) || !codec.contentEquals(it[UpgradeTag.CODEC])
        }
      ) quicAuthenticationFailed()
      if (proposal.number(UpgradeTag.CARRIER) != 2 || ack.number(UpgradeTag.PHASE) != 0 ||
        listOf(accept, ready, ack).any { !it.upgradeId.contentEquals(proposal.upgradeId) } ||
        !sha256(flights[2]).contentEquals(accept[UpgradeTag.DIGEST]) ||
        !sha256(flights[4]).contentEquals(ack[UpgradeTag.DIGEST])
      ) quicAuthenticationFailed()
      val (client, server) = if (proposal.number(UpgradeTag.LISTENER) == 1) ready to ack else ack to ready
      val trustC = trust(client, alpn)
      val trustS = trust(server, alpn)
      return QuicAttachTranscript(
        session, service.decodeToString(), codec.decodeToString(), if (session.initiator) trustS else trustC,
        proposal.upgradeId, trustC.spkiSha256, trustS.spkiSha256, flights,
      )
    }

    private fun trust(flight: UpgradeMessage, alpn: String): QuicPeerTrust {
      if (flight[UpgradeTag.ALPN]?.decodeToString() != alpn) quicAuthenticationFailed()
      val ca = flight[UpgradeTag.CA] ?: quicAuthenticationFailed()
      val pin = flight[UpgradeTag.PIN] ?: quicAuthenticationFailed()
      return QuicPeerTrust(ca, pin, alpn)
    }

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
  }
}

internal class QuicAuthorization(
  val transcript: QuicAttachTranscript,
  val generation: Long,
  val proposer: Boolean,
  val expectedClient: Boolean? = null,
  private val remaining: () -> Long,
) {
  private var claimed = false
  private var consumed = false

  @Synchronized
  fun claim() {
    if (claimed || remaining() <= 0) quicAuthenticationFailed()
    claimed = true
  }

  @Synchronized
  fun consume() {
    if (!claimed || consumed || remaining() <= 0) quicAuthenticationFailed()
    consumed = true
  }

  fun timeoutMillis(): Long = minOf(remaining(), 10_000)
}

internal class QuicAttach(
  private val link: MultiplexedLink,
  private val authorization: QuicAuthorization,
  private val random: (Int) -> ByteArray = TransportCrypto::randomBytes,
) {
  private val transcript = authorization.transcript

  fun verifyTls() {
    val tls = link.tls
    if (!tls.mutuallyAuthenticated || tls.resumed || tls.earlyData || tls.alpn != transcript.trust.alpn ||
      !MessageDigest.isEqual(tls.peerSpkiSha256, transcript.trust.spkiSha256)
    ) quicAuthenticationFailed()
    if (authorization.expectedClient?.let { it != link.client } == true) quicAuthenticationFailed()
  }

  suspend fun prove(control: QuicControl): ByteArray {
    val hash = if (link.client) dial(control) else listen(control)
    control.probeBeforeCommit(random(16))
    return hash
  }

  suspend fun commit(control: QuicControl, hash: ByteArray, authorize: (consume: Boolean) -> Unit) {
    if (authorization.proposer) {
      control.send(QuicOp.COMMIT, hash) { authorize(false) }
      verify(control.expect(QuicOp.COMMITTED), hash)
      authorize(true)
    } else {
      verify(control.expect(QuicOp.COMMIT), hash)
      authorize(true)
      control.send(QuicOp.COMMITTED, hash)
    }
  }

  private suspend fun dial(control: QuicControl): ByteArray {
    val challenge = random(32)
    val me = transcript.session.initiator
    control.send(QuicOp.INIT, transcript.initiation(challenge))
    val response = control.expect(QuicOp.CHALLENGE)
    val hash = transcript.hash(me, challenge, response.copyOfRange(0, 32))
    verify(response.copyOfRange(32, 64), transcript.proof(!me, QuicOp.CHALLENGE, hash))
    control.send(QuicOp.PROVE, transcript.proof(me, QuicOp.PROVE, hash))
    verify(control.expect(QuicOp.VERIFIED), transcript.proof(!me, QuicOp.VERIFIED, hash))
    return hash
  }

  private suspend fun listen(control: QuicControl): ByteArray {
    val init = control.expect(QuicOp.INIT)
    val dialer = init.copyOfRange(24, 56)
    verify(init, transcript.initiation(dialer))
    val me = transcript.session.initiator
    val listener = random(32)
    val hash = transcript.hash(!me, dialer, listener)
    control.send(QuicOp.CHALLENGE, listener + transcript.proof(me, QuicOp.CHALLENGE, hash))
    verify(control.expect(QuicOp.PROVE), transcript.proof(!me, QuicOp.PROVE, hash))
    control.send(QuicOp.VERIFIED, transcript.proof(me, QuicOp.VERIFIED, hash))
    return hash
  }

  private fun verify(actual: ByteArray, expected: ByteArray) {
    if (!MessageDigest.isEqual(expected, actual)) quicAuthenticationFailed()
  }
}

internal fun quicAuthenticationFailed(): Nothing =
  quicFailure(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "QUIC candidate authentication failed")
