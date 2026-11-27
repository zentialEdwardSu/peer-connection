package com.betterhv.transport.core.wire

import com.betterhv.transport.core.TransportErrorCode

interface WireCodec<F : Any> {
  fun encodeFrame(frame: F): ByteArray
  fun decodeFrame(bytes: ByteArray): F
  fun tagOf(frame: F): Int
  fun pingFrame(sentAtMs: Long): F
  fun errorFrame(code: TransportErrorCode, message: String): F
  fun resetFrame(code: TransportErrorCode, message: String, retryable: Boolean = false): F
  fun isPing(frame: F): Boolean
  fun extractError(frame: F): WireError?
  fun extractReset(frame: F): WireError?

  fun encodeClientHello(hello: HelloData.Client): ByteArray
  fun decodeClientHello(bytes: ByteArray): HelloData.Client
  fun encodeServerHello(hello: HelloData.Server): ByteArray
  fun decodeServerHello(bytes: ByteArray): HelloData.Server
  fun encodePairing(message: PairingMessage): ByteArray
  fun decodePairing(bytes: ByteArray): PairingMessage

  /** Encodes the inner SRP message alone for the PSK transcript. */
  fun pairingTranscript(message: PairingData): ByteArray

  fun encodeTicket(ticket: SessionTicketData): ByteArray
  fun decodeTicket(bytes: ByteArray): SessionTicketData
  fun encodeDiscovery(discovery: DiscoveryData): ByteArray
  fun decodeDiscovery(bytes: ByteArray): DiscoveryData
}

data class WireError(val code: TransportErrorCode, val message: String, val retryable: Boolean = false)

data class TransportEndpoint(val host: String, val port: Int)

data class P2pGroupInfo(
  val ssid: String,
  val groupOwnerIp: ByteArray,
  val port: Int,
  val band: Int = 0,
  val state: Int = 0,
  val passphrase: String = "",
)

data class TransportCapabilities(
  val transports: Int = 0,
  val lan: TransportEndpoint? = null,
  val p2p: P2pGroupInfo? = null,
  val ssidFingerprint: ByteArray = byteArrayOf(),
  val maxStreams: Int = 0,
  val maxRecordBytes: Int = 0,
  val maxInflightBytes: Long = 0,
  val features: Int = 0,
  val lanCandidates: List<TransportEndpoint> = emptyList(),
  val deviceName: String = "",
  val extraCapabilities: ByteArray = byteArrayOf(),
)

data class SessionTicketData(
  val version: Int,
  val sessionId: ByteArray,
  val listenerDeviceId: String,
  val peerDeviceId: String,
  val expiresAtMs: Long,
  val listenerPort: Int,
  val connectionNonce: ByteArray,
)

data class DiscoveryData(
  val major: Int = 4,
  val identityHash: ByteArray = byteArrayOf(),
  val flags: Int = 0,
  val connectableAddress: ByteArray = byteArrayOf(),
  val features: Int = 0,
  val tcpPort: Int = 0,
  val deviceName: String = "",
  val probeNonce: ByteArray = byteArrayOf(),
  val extraPayload: ByteArray = byteArrayOf(),
)

sealed interface PairingData {
  data class Init(val deviceId: String, val deviceName: String, val clientPublic: ByteArray) : PairingData
  data class Challenge(
    val deviceId: String,
    val deviceName: String,
    val salt: ByteArray,
    val serverPublic: ByteArray,
  ) : PairingData
  data class Confirm(val clientProof: ByteArray) : PairingData
  data class Result(
    val serverProof: ByteArray = byteArrayOf(),
    val error: TransportErrorCode = TransportErrorCode.ERROR_CODE_UNSPECIFIED,
    val attemptsLeft: Int = 0,
  ) : PairingData
}

/** [rawTranscriptBytes] holds the received inner Init or Challenge bytes when available. */
data class PairingMessage(val data: PairingData, val rawTranscriptBytes: ByteArray? = null) {
  fun transcript(codec: WireCodec<*>): ByteArray = rawTranscriptBytes ?: codec.pairingTranscript(data)
}

sealed interface HelloData {
  data class Client(
    val major: Int,
    val minorMin: Int,
    val minorMax: Int,
    val deviceId: String,
    val clientTimeMs: Long,
    val capabilities: TransportCapabilities,
    val requestPayload: ByteArray? = null,
    val maxRecordBytes: Int = 0,
    val listenerTicket: SessionTicketData? = null,
    val resumeToken: ByteArray = byteArrayOf(),
  ) : HelloData

  data class Server(
    val major: Int,
    val minor: Int,
    val sessionId: ByteArray,
    val serverNonce: ByteArray,
    val capabilities: TransportCapabilities,
    val offersPayload: List<ByteArray> = emptyList(),
    val acceptedFeatures: Int = 0,
    val keepaliveMs: Int = 0,
    val serverTimeMs: Long = 0,
    val listenerTicket: SessionTicketData? = null,
    val rejection: WireError? = null,
  ) : HelloData
}
