package com.betterhv.transport.core.pairing

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.PairingData
import com.betterhv.transport.core.wire.PairingMessage
import com.betterhv.transport.core.wire.WireCodec
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.codec.RecordCodec
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

class PairingException(code: TransportErrorCode, message: String, val attemptsLeft: Int = 0) :
  TransportException(code, message)

/** Result of a successful pairing: the peer's full identity and the 32-byte session PSK. */
class PairingOutcome(val peerDeviceId: String, val peerDeviceName: String, val psk: ByteArray)

/**
 * SRP-6a over the RFC 5054 2048-bit group with SHA-256, keyed by the six-digit code.
 *
 * A passive observer learns nothing that allows an offline guess of the code, and an active
 * attacker can test exactly one code per protocol run, which the attempt limit bounds.
 */
internal object Srp {
  val N = BigInteger(
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E075" +
      "7767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE8" +
      "2918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A" +
      "23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA" +
      "032CFBDBF52FB37861602790" +
      "04E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B5C803D89F7AE4" +
      "35DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73",
    16,
  )
  val g: BigInteger = BigInteger.valueOf(2)
  val LENGTH = (N.bitLength() + 7) / 8
  val k: BigInteger = hashInt(pad(N), pad(g))

  fun pad(value: BigInteger): ByteArray {
    val raw = value.toByteArray().let { if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }
    require(raw.size <= LENGTH) { "SRP value exceeds the group size" }
    return ByteArray(LENGTH - raw.size) + raw
  }

  fun hash(vararg parts: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").run {
    parts.forEach(::update)
    digest()
  }

  fun hashInt(vararg parts: ByteArray): BigInteger = BigInteger(1, hash(*parts))

  fun x(salt: ByteArray, identity: String, code: String): BigInteger =
    hashInt(salt, hash("$identity:$code".encodeToByteArray()))

  fun randomExponent(random: SecureRandom): BigInteger {
    while (true) {
      val candidate = BigInteger(1, ByteArray(EXPONENT_BYTES).also(random::nextBytes))
      if (candidate.signum() != 0) return candidate
    }
  }

  fun proofs(a: BigInteger, b: BigInteger, s: BigInteger): Pair<ByteArray, ByteArray> {
    val m1 = hash(pad(a), pad(b), pad(s))
    val m2 = hash(pad(a), m1, pad(s))
    return m1 to m2
  }

  fun psk(s: BigInteger, transcript: ByteArray, domain: String): ByteArray =
    TransportCrypto.hkdfSha256(hash(pad(s)), hash(transcript), "$domain/pairing-psk".encodeToByteArray(), PSK_BYTES)

  fun isValidPublic(value: BigInteger): Boolean = value.signum() > 0 && value.mod(N).signum() != 0 && value < N

  const val EXPONENT_BYTES = 32
  const val SALT_BYTES = 16
  const val PSK_BYTES = 32
}

object PairingCode {
  private val random = SecureRandom()

  fun generate(): String = random.nextInt(1_000_000).toString().padStart(6, '0')

  fun isValid(code: String): Boolean = code.length == 6 && code.all { it in '0'..'9' }
}

/**
 * Initiator shows [code] and starts the exchange. Single use; create a new instance for a
 * retry so every run has fresh SRP randomness.
 */
class PairingInitiator(
  private val code: String,
  private val localDeviceId: String,
  private val localDeviceName: String,
  private val random: SecureRandom = SecureRandom(),
  private val codec: WireCodec<*> = DefaultBinaryWireCodec,
  private val config: TransportConfig = TransportConfig.DEFAULT,
) {
  init {
    require(PairingCode.isValid(code)) { "Pairing code must contain six digits" }
    require(localDeviceId.isNotBlank())
  }

  private val a = Srp.randomExponent(random)
  private val publicA = Srp.g.modPow(a, Srp.N)
  private var init: PairingMessage? = null
  private var challenge: PairingMessage? = null
  private var expectedServerProof: ByteArray? = null
  private var secret: BigInteger? = null

  fun start(): PairingMessage {
    check(init == null) { "Pairing already started" }
    val data = PairingData.Init(localDeviceId, localDeviceName, Srp.pad(publicA))
    return PairingMessage(data, codec.pairingTranscript(data)).also { init = it }
  }

  fun onChallenge(message: PairingMessage): PairingMessage {
    check(init != null && challenge == null) { "Unexpected pairing challenge" }
    val value = message.data as? PairingData.Challenge
      ?: throw PairingException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Expected pairing challenge")
    val publicB = BigInteger(1, value.serverPublic)
    if (!Srp.isValidPublic(publicB) || value.salt.size != Srp.SALT_BYTES || value.deviceId.isBlank()) {
      throw PairingException(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Invalid pairing challenge")
    }
    val u = Srp.hashInt(Srp.pad(publicA), Srp.pad(publicB))
    if (u.signum() == 0) {
      throw PairingException(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Invalid pairing challenge")
    }
    val x = Srp.x(value.salt, localDeviceId, code)
    val base = publicB.subtract(Srp.k.multiply(Srp.g.modPow(x, Srp.N))).mod(Srp.N)
    val s = base.modPow(a.add(u.multiply(x)), Srp.N)
    val (m1, m2) = Srp.proofs(publicA, publicB, s)
    challenge = message
    expectedServerProof = m2
    secret = s
    return PairingMessage(PairingData.Confirm(m1))
  }

  fun onResult(message: PairingMessage): PairingOutcome {
    val value = message.data as? PairingData.Result
      ?: throw PairingException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Expected pairing result")
    checkResult(value)
    val flight = checkNotNull(challenge) { "Pairing result before challenge" }
    val peer = flight.data as PairingData.Challenge
    val expected = checkNotNull(expectedServerProof)
    if (!MessageDigest.isEqual(expected, value.serverProof)) {
      throw PairingException(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Peer could not prove the pairing code")
    }
    val transcript = checkNotNull(init).transcript(codec) + flight.transcript(codec)
    val psk = Srp.psk(checkNotNull(secret), transcript, config.kdfDomain)
    return PairingOutcome(peer.deviceId, peer.deviceName, psk)
  }

  private fun checkResult(value: PairingData.Result) {
    if (value.error != TransportErrorCode.ERROR_CODE_UNSPECIFIED) {
      throw PairingException(value.error, "Pairing code was rejected", value.attemptsLeft)
    }
  }
}

/**
 * Responder enters [code]. Each `PairInit` is one attempt; after [maxAttempts]
 * failed proofs or [ttlMillis] the responder refuses further attempts.
 */
class PairingResponder(
  private val code: String,
  private val localDeviceId: String,
  private val localDeviceName: String,
  private val maxAttempts: Int = DEFAULT_MAX_ATTEMPTS,
  private val ttlMillis: Long = DEFAULT_TTL_MILLIS,
  private val clock: () -> Long = System::currentTimeMillis,
  private val random: SecureRandom = SecureRandom(),
  private val codec: WireCodec<*> = DefaultBinaryWireCodec,
  private val config: TransportConfig = TransportConfig.DEFAULT,
) {
  init {
    require(PairingCode.isValid(code)) { "Pairing code must contain six digits" }
    require(maxAttempts > 0)
  }

  private val startedAt = clock()
  private var failures = 0
  private var completed = false
  private var attempt: Attempt? = null

  private class Attempt(
    val init: PairingMessage,
    val challenge: PairingMessage,
    val publicA: BigInteger,
    val publicB: BigInteger,
    val secret: BigInteger,
  )

  val attemptsLeft: Int @Synchronized get() = (maxAttempts - failures).coerceAtLeast(0)

  @Synchronized
  fun isActive(nowMillis: Long = clock()): Boolean =
    !completed && failures < maxAttempts && nowMillis - startedAt < ttlMillis

  @Synchronized
  fun onInit(message: PairingMessage): PairingMessage {
    ensureActive()
    val value = message.data as? PairingData.Init
      ?: throw PairingException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Expected pairing request")
    val publicA = BigInteger(1, value.clientPublic)
    if (!Srp.isValidPublic(publicA) || value.deviceId.isBlank()) {
      throw PairingException(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Invalid pairing request", attemptsLeft)
    }
    val salt = ByteArray(Srp.SALT_BYTES).also(random::nextBytes)
    val v = Srp.g.modPow(Srp.x(salt, value.deviceId, code), Srp.N)
    val b = Srp.randomExponent(random)
    val publicB = Srp.k.multiply(v).add(Srp.g.modPow(b, Srp.N)).mod(Srp.N)
    val u = Srp.hashInt(Srp.pad(publicA), Srp.pad(publicB))
    val s = publicA.multiply(v.modPow(u, Srp.N)).mod(Srp.N).modPow(b, Srp.N)
    val data = PairingData.Challenge(localDeviceId, localDeviceName, salt, Srp.pad(publicB))
    val challenge = PairingMessage(data, codec.pairingTranscript(data))
    attempt = Attempt(message, challenge, publicA, publicB, s)
    return challenge
  }

  /** Returns the reply and, when the proof matched, the pairing outcome. */
  @Synchronized
  fun onConfirm(message: PairingMessage): Pair<PairingMessage, PairingOutcome?> {
    ensureActive()
    val value = message.data as? PairingData.Confirm
      ?: throw PairingException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Expected pairing proof")
    val current = attempt ?: throw PairingException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Confirm before init")
    attempt = null
    val (m1, m2) = Srp.proofs(current.publicA, current.publicB, current.secret)
    if (!MessageDigest.isEqual(m1, value.clientProof)) {
      failures++
      val error = PairingData.Result(
        error = TransportErrorCode.ERROR_AUTHENTICATION_FAILED,
        attemptsLeft = attemptsLeft,
      )
      return PairingMessage(error) to null
    }
    completed = true
    val peer = current.init.data as PairingData.Init
    val transcript = current.init.transcript(codec) + current.challenge.transcript(codec)
    val outcome = PairingOutcome(peer.deviceId, peer.deviceName, Srp.psk(current.secret, transcript, config.kdfDomain))
    return PairingMessage(PairingData.Result(serverProof = m2)) to outcome
  }

  private fun ensureActive() {
    if (completed) throw PairingException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Pairing already completed")
    if (failures >= maxAttempts) {
      throw PairingException(TransportErrorCode.ERROR_RATE_LIMITED, "Too many wrong pairing codes")
    }
    if (clock() - startedAt >= ttlMillis) {
      throw PairingException(TransportErrorCode.ERROR_TICKET_EXPIRED, "Pairing code expired")
    }
  }

  companion object {
    const val DEFAULT_MAX_ATTEMPTS = 3
    const val DEFAULT_TTL_MILLIS = 2 * 60_000L
  }
}

/** Clear-text framing of [PairingMessage] in [RecordCodec.FLAG_PAIRING] records. */
object PairingRecords {
  fun encode(
    frame: PairingMessage,
    response: Boolean,
    messageId: Int,
    maxFragmentBody: Int,
    codec: WireCodec<*> = DefaultBinaryWireCodec,
    config: TransportConfig = TransportConfig.DEFAULT,
  ): List<ByteArray> {
    val flags = RecordCodec.FLAG_PAIRING or if (response) RecordCodec.FLAG_RESPONSE else 0
    val header = RecordCodec.Header(flags, keyId = 0, sessionId = 0L, streamId = 0, messageId = messageId)
    return RecordCodec.sealClear(header, codec.encodePairing(frame), maxFragmentBody, config)
  }

  fun isPairingRecord(record: ByteArray, config: TransportConfig = TransportConfig.DEFAULT): Boolean =
    record.size > RecordCodec.HEADER_BYTES && record[0] == config.magic0 &&
      record[1] == config.magic1 && (record[3].toInt() and RecordCodec.FLAG_PAIRING) != 0

  /** Reassembles fragments of one direction; a new index-0 fragment restarts the message. */
  class Reassembler(
    private val codec: WireCodec<*> = DefaultBinaryWireCodec,
    private val config: TransportConfig = TransportConfig.DEFAULT,
  ) {
    private val parts = ArrayList<ByteArray>()
    private var count = 0
    private var messageId = 0

    @Synchronized
    fun add(record: ByteArray): PairingMessage? {
      val fragment = RecordCodec.parse(record, config)
      if (!fragment.header.isPairing) {
        throw RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Not a pairing record")
      }
      if (fragment.index == 0) {
        parts.clear()
        count = fragment.count
        messageId = fragment.header.messageId
      } else if (fragment.header.messageId != messageId || fragment.index != parts.size) {
        parts.clear()
        return null
      }
      parts += record
      if (parts.size < count) return null
      val payload = RecordCodec.openClear(parts.toList(), config)
      parts.clear()
      return try {
        codec.decodePairing(payload)
      } catch (error: Throwable) {
        throw RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Malformed pairing frame")
      }
    }
  }
}
