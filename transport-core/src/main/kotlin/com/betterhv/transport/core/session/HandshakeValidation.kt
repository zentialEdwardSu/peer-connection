package com.betterhv.transport.core.session

import com.betterhv.transport.core.wire.HelloData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.TransportErrorCode

/** Result of validating a `ClientHello` before any session state is created. */
sealed interface HandshakeVerdict {
  data object Accept : HandshakeVerdict
  data class Reject(
    val code: TransportErrorCode,
    val message: String,
    val serverTimeMs: Long? = null,
    val retryable: Boolean = false,
  ) : HandshakeVerdict
}

/**
 * Bounded replay protection for handshakes.
 *
 * Nonces are retained in memory for the lifetime of the guard.
 */
class HandshakeReplayGuard(
  private val capacity: Int = 256,
  private val clockSkewMillis: Long = 120_000L,
) {
  init {
    require(capacity > 0)
  }

  private val nonces = object : LinkedHashMap<String, Long>(capacity, 0.75f, true) {
    override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean = size > capacity
  }

  @Synchronized
  fun check(
    hello: HelloData.Client,
    clientNonce: ByteArray,
    nowMs: Long,
    supportedMajor: Int = SUPPORTED_MAJOR,
  ): HandshakeVerdict {
    if (hello.deviceId.isBlank()) {
      return HandshakeVerdict.Reject(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Missing device id")
    }
    if (hello.major != supportedMajor) {
      return HandshakeVerdict.Reject(
        TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL,
        "Unsupported major ${hello.major}",
      )
    }
    if (clientNonce.size != NONCE_BYTES) {
      return HandshakeVerdict.Reject(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Invalid handshake nonce")
    }
    val skew = nowMs - hello.clientTimeMs
    if (skew > clockSkewMillis || skew < -clockSkewMillis) {
      return HandshakeVerdict.Reject(
        TransportErrorCode.ERROR_CLOCK_SKEW,
        "Client clock is outside the handshake window",
        serverTimeMs = nowMs,
        retryable = true,
      )
    }
    val nonce = clientNonce.joinToString("") { "%02x".format(it) }
    if (nonces.containsKey(nonce)) {
      return HandshakeVerdict.Reject(TransportErrorCode.ERROR_REPLAY_REJECTED, "Replayed handshake nonce")
    }
    nonces[nonce] = nowMs
    return HandshakeVerdict.Accept
  }

  @Synchronized
  fun reset() {
    nonces.clear()
  }

  companion object {
    const val SUPPORTED_MAJOR = 4
    const val SUPPORTED_MINOR = 0
    const val NONCE_BYTES = 16
  }
}

/** Limits agreed by both peers. Endpoints stay in each peer's own capability set. */
data class NegotiatedCapabilities(
  val transports: Int,
  val maxStreams: Int,
  val maxRecordBytes: Int,
  val maxInflightBytes: Long,
  val features: Int,
)

object CapabilityNegotiator {
  const val DEFAULT_MAX_STREAMS = 8
  const val DEFAULT_MAX_RECORD_BYTES = 64 * 1024
  const val DEFAULT_MAX_INFLIGHT_BYTES = 4L * 1024L * 1024L

  fun negotiate(local: TransportCapabilities, remote: TransportCapabilities): NegotiatedCapabilities {
    val transports = local.transports and remote.transports
    return NegotiatedCapabilities(
      transports = transports,
      maxStreams = minPositive(local.maxStreams, remote.maxStreams, DEFAULT_MAX_STREAMS),
      maxRecordBytes = minPositive(local.maxRecordBytes, remote.maxRecordBytes, DEFAULT_MAX_RECORD_BYTES),
      maxInflightBytes = minPositive(local.maxInflightBytes, remote.maxInflightBytes, DEFAULT_MAX_INFLIGHT_BYTES),
      features = local.features and remote.features,
    )
  }

  /** Returns the highest minor both sides can speak, or null when the ranges do not overlap. */
  fun chooseMinor(clientMin: Int, clientMax: Int, serverSupported: Int = 0): Int? {
    if (clientMin > clientMax) return null
    if (serverSupported < clientMin) return null
    return minOf(serverSupported, clientMax)
  }

  private fun minPositive(first: Int, second: Int, fallback: Int): Int {
    val values = listOf(first, second).filter { it > 0 }
    return values.minOrNull() ?: fallback
  }

  private fun minPositive(first: Long, second: Long, fallback: Long): Long {
    val values = listOf(first, second).filter { it > 0 }
    return values.minOrNull() ?: fallback
  }
}
