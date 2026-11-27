package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.wire.HelloData
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.WireCodec
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.crypto.SessionKeys

class HandshakeException(
  code: TransportErrorCode,
  message: String,
  val retryable: Boolean = false,
) : TransportException(code, message)

data class PairingKey(val deviceId: String, val psk: ByteArray) {
  override fun equals(other: Any?): Boolean = other is PairingKey &&
    deviceId == other.deviceId && psk.contentEquals(other.psk)

  override fun hashCode(): Int = 31 * deviceId.hashCode() + psk.contentHashCode()
}

/** Resolves the PSK selected by the clear-text `key_id` hint. */
fun interface PairingKeyStore {
  fun resolve(keyId: Int): PairingKey?
}

data class ClientSession(
  val sessionId: ByteArray,
  val keys: SessionKeys,
  val serverHello: HelloData.Server,
  val capabilities: NegotiatedCapabilities,
  val offersPayload: List<ByteArray>,
) {
  override fun equals(other: Any?): Boolean = other is ClientSession &&
    sessionId.contentEquals(other.sessionId) && serverHello == other.serverHello

  override fun hashCode(): Int = sessionId.contentHashCode()
}

data class ServerSession(
  val sessionId: ByteArray,
  val keys: SessionKeys,
  val clientHello: HelloData.Client,
  val capabilities: NegotiatedCapabilities,
  val clientNonce: ByteArray,
  val serverNonce: ByteArray,
)

/**
 * One-round-trip handshake for the v4 protocol.
 *
 * HelloData.Client and HelloData.Server are each sealed as a single HELLO record (possibly fragmented by
 * the transport). The clear 16-byte handshake nonce in the record header is the only extra input
 * needed to derive the flight key, so neither side needs a preliminary exchange.
 */
class ClientHandshake(
  private val pairingKey: ByteArray,
  private val deviceId: String,
  private val capabilities: TransportCapabilities,
  private val codec: WireCodec<*>,
  private val requestPayload: ByteArray? = null,
  private val listenerTicket: SessionTicketData? = null,
  private val maxFragmentBody: Int = DEFAULT_FRAGMENT_BODY,
  private val clock: () -> Long = System::currentTimeMillis,
  private val randomBytes: (Int) -> ByteArray = TransportCrypto::randomBytes,
  private val config: TransportConfig = TransportConfig.DEFAULT,
) {
  private val keyId = SessionKeys.keyId(pairingKey, config.kdfDomain)
  private var clientNonce: ByteArray? = null

  fun start(): List<ByteArray> {
    check(clientNonce == null) { "Handshake already started" }
    val nonce = randomBytes(SessionKeys.NONCE_BYTES)
    val nonceCopy = nonce.copyOf()
    val hello = HelloData.Client(
      config.major, config.minorMin, config.minorMax, deviceId, clock(), capabilities,
      requestPayload, maxFragmentBody, listenerTicket,
    )
    val header = RecordCodec.Header(
      flags = RecordCodec.FLAG_ENCRYPTED or RecordCodec.FLAG_HELLO,
      keyId = keyId,
      sessionId = 0L,
      streamId = 0,
      messageId = 1,
    )
    val records = RecordCodec.seal(
      SessionKeys.helloKey(pairingKey, keyId, nonceCopy, config.kdfDomain),
      header,
      codec.encodeClientHello(hello),
      maxFragmentBody,
      nonceCopy,
      config,
    )
    clientNonce = nonceCopy
    return records
  }

  fun complete(serverRecords: List<ByteArray>): ClientSession {
    val nonce = requireNotNull(clientNonce) { "Handshake was not started" }
    val firstRecord = serverRecords.firstOrNull()
      ?: throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Empty reply")
    val first = RecordCodec.parse(firstRecord, config)
    if (!first.header.isHello || !first.header.isResponse || first.header.sessionId != 0L) {
      throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Unexpected server flight")
    }
    if (first.header.messageId != 1 || first.header.keyId != 0 || first.header.streamId != 0) {
      throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Unexpected reply sequence")
    }
    val serverNonce = handshakeNonce(serverRecords.first())
    val plaintext = try {
      RecordCodec.open(
        SessionKeys.replyKey(pairingKey, nonce, serverNonce, config.kdfDomain),
        serverRecords,
        config,
      )
    } catch (error: RecordCodec.RecordException) {
      throw failure(error.code, error.message ?: "Reply authentication failed")
    }
    val hello = try {
      codec.decodeServerHello(plaintext)
    } catch (error: Throwable) {
      throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Malformed HelloData.Server")
    }
    if (hello.major != config.major) {
      throw failure(TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL, "Server major ${hello.major}")
    }
    if (hello.minor !in config.minorMin..config.minorMax) {
      throw failure(TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL, "Server minor ${hello.minor}")
    }
    hello.rejection?.let { throw HandshakeException(it.code, it.message, it.retryable) }
    val sessionId = hello.sessionId
    if (sessionId.size != SessionKeys.SESSION_ID_BYTES || sessionId.all { it == 0.toByte() }) {
      throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Invalid session id")
    }
    if (hello.serverNonce.isNotEmpty() &&
      !hello.serverNonce.contentEquals(serverNonce)
    ) {
      throw failure(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Server nonce mismatch")
    }
    val keys = SessionKeys.derive(pairingKey, keyId, nonce, serverNonce, sessionId, config.kdfDomain)
    return ClientSession(
      sessionId = sessionId,
      keys = keys,
      serverHello = hello,
      capabilities = CapabilityNegotiator.negotiate(capabilities, hello.capabilities),
      offersPayload = hello.offersPayload,
    )
  }

  private fun handshakeNonce(record: ByteArray): ByteArray {
    if (record.size < RecordCodec.HELLO_HEADER_BYTES) {
      throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Missing handshake nonce")
    }
    return record.copyOfRange(RecordCodec.HEADER_BYTES, RecordCodec.HELLO_HEADER_BYTES)
  }

  private fun failure(code: TransportErrorCode, message: String): HandshakeException =
    HandshakeException(code, message)
}

class ServerHandshake(
  private val pairings: PairingKeyStore,
  private val capabilities: TransportCapabilities,
  private val codec: WireCodec<*>,
  private val offersForRequest: (ByteArray?) -> List<ByteArray> = { emptyList() },
  private val replayGuard: HandshakeReplayGuard = HandshakeReplayGuard(),
  private val maxFragmentBody: Int = DEFAULT_FRAGMENT_BODY,
  private val keepaliveMillis: Int = 5_000,
  private val clock: () -> Long = System::currentTimeMillis,
  private val randomBytes: (Int) -> ByteArray = TransportCrypto::randomBytes,
  private val config: TransportConfig = TransportConfig.DEFAULT,
) {
  fun accept(
    records: List<ByteArray>,
    offersFor: ((HelloData.Client) -> List<ByteArray>)? = null,
    listenerTicketFor: ((HelloData.Client, ByteArray) -> SessionTicketData?)? = null,
  ): Pair<List<ByteArray>, ServerSession> {
    val firstRecord = records.firstOrNull()
      ?: throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Empty hello")
    val first = RecordCodec.parse(firstRecord, config)
    if (!first.header.isHello || first.header.isResponse || first.header.sessionId != 0L ||
      first.header.streamId != 0 || first.header.messageId != 1
    ) {
      throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Expected a HelloData.Client")
    }
    val pairing = pairings.resolve(first.header.keyId)
      ?: throw failure(TransportErrorCode.ERROR_UNKNOWN_PAIRING, "Unknown pairing key")
    val clientNonce = handshakeNonce(records.first())
    val plaintext = try {
      RecordCodec.open(
        SessionKeys.helloKey(pairing.psk, first.header.keyId, clientNonce, config.kdfDomain),
        records,
        config,
      )
    } catch (error: RecordCodec.RecordException) {
      throw failure(error.code, error.message ?: "HelloData.Client authentication failed")
    }
    val hello = try {
      codec.decodeClientHello(plaintext)
    } catch (error: Throwable) {
      throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Malformed HelloData.Client")
    }
    if (hello.deviceId != pairing.deviceId) {
      throw failure(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Device id does not match the pairing")
    }
    when (val verdict = replayGuard.check(hello, clientNonce, clock(), config.major)) {
      is HandshakeVerdict.Reject -> throw HandshakeException(
        verdict.code,
        verdict.message,
        verdict.retryable,
      )

      HandshakeVerdict.Accept -> Unit
    }
    val min = maxOf(hello.minorMin, config.minorMin)
    val minor = CapabilityNegotiator.chooseMinor(min, hello.minorMax, config.minorMax)
      ?: throw failure(TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL, "No overlapping protocol minor")
    val serverNonce = randomBytes(SessionKeys.NONCE_BYTES)
    val sessionId = newSessionId()
    val reply = HelloData.Server(
      config.major, minor, sessionId, serverNonce, capabilities,
      offersFor?.invoke(hello) ?: offersForRequest(hello.requestPayload),
      capabilities.features and hello.capabilities.features, keepaliveMillis, clock(),
      listenerTicketFor?.invoke(hello, sessionId),
    )
    val header = RecordCodec.Header(
      flags = RecordCodec.FLAG_ENCRYPTED or RecordCodec.FLAG_HELLO or RecordCodec.FLAG_RESPONSE,
      keyId = 0,
      sessionId = 0L,
      streamId = 0,
      messageId = 1,
    )
    val replyRecords = RecordCodec.seal(
      SessionKeys.replyKey(pairing.psk, clientNonce, serverNonce, config.kdfDomain),
      header,
      codec.encodeServerHello(reply),
      maxFragmentBody,
      serverNonce,
      config,
    )
    val session = ServerSession(
      sessionId = sessionId,
      keys = SessionKeys.derive(
        pairing.psk, first.header.keyId, clientNonce, serverNonce, sessionId, config.kdfDomain,
      ),
      clientHello = hello,
      capabilities = CapabilityNegotiator.negotiate(capabilities, hello.capabilities),
      clientNonce = clientNonce,
      serverNonce = serverNonce,
    )
    return replyRecords to session
  }

  private fun handshakeNonce(record: ByteArray): ByteArray {
    if (record.size < RecordCodec.HELLO_HEADER_BYTES) {
      throw failure(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Missing handshake nonce")
    }
    return record.copyOfRange(RecordCodec.HEADER_BYTES, RecordCodec.HELLO_HEADER_BYTES)
  }

  private fun newSessionId(): ByteArray {
    repeat(4) {
      val candidate = randomBytes(SessionKeys.SESSION_ID_BYTES)
      if (candidate.any { byte -> byte != 0.toByte() }) return candidate
    }
    throw failure(TransportErrorCode.ERROR_INTERNAL, "Could not allocate a session id")
  }

  private fun failure(code: TransportErrorCode, message: String): HandshakeException =
    HandshakeException(code, message)
}

private const val DEFAULT_FRAGMENT_BODY = 256
