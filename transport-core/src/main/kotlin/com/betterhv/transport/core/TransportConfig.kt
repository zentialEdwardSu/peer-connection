package com.betterhv.transport.core

data class TransportConfig(
  val magic0: Byte = 'N'.code.toByte(),
  val magic1: Byte = 'L'.code.toByte(),
  val version: Int = 4,
  val kdfDomain: String = "notelink/v4",
  val tcpControlMagic: ByteArray = "NLC4".encodeToByteArray(),
  val discoveryMagic: ByteArray = "NLD4".encodeToByteArray(),
  val discoveryPort: Int = 39818,
  val lanPort: Int = DEFAULT_LAN_PORT,
  val p2pPrefix: String = "DIRECT-BH-",
  val p2pCredentialsLabel: String = "$kdfDomain/p2p/credentials",
  val major: Int = 4,
  val minorMin: Int = 0,
  val minorMax: Int = 0,
) {
  init {
    require(version in 0..255 && tcpControlMagic.size == 4 && discoveryMagic.size == 4)
    require(tcpControlMagic[0] != 1.toByte())
    require(minorMin in 0..minorMax)
  }

  companion object {
    val DEFAULT = TransportConfig()
  }
}

open class TransportException(
  val code: TransportErrorCode,
  message: String,
  cause: Throwable? = null,
) : IllegalStateException(message, cause)

enum class TransportErrorCode(val wireCode: Int) {
  ERROR_CODE_UNSPECIFIED(0),
  ERROR_UNSUPPORTED_PROTOCOL(1),
  ERROR_UNSUPPORTED_MODE(2),
  ERROR_INVALID_ENDPOINT(3),
  ERROR_NETWORK_UNKNOWN(4),
  ERROR_SSID_MISMATCH(5),
  ERROR_CONNECTION_TIMEOUT(6),
  ERROR_CONNECTION_REFUSED(7),
  ERROR_UNREACHABLE(8),
  ERROR_AUTHENTICATION_FAILED(9),
  ERROR_INTEGRITY_FAILED(10),
  ERROR_CANCELLED(11),
  ERROR_BUSY(12),
  ERROR_INTERNAL(13),
  ERROR_PROTOCOL_MISMATCH(14),
  ERROR_REPLAY_REJECTED(15),
  ERROR_CLOCK_SKEW(16),
  ERROR_UNKNOWN_PAIRING(17),
  ERROR_MESSAGE_TOO_LARGE(18),
  ERROR_STREAM_RESET(19),
  ERROR_GROUP_LOST(20),
  ERROR_RESOURCE_EXHAUSTED(21),
  ERROR_RATE_LIMITED(22),
  ERROR_STALLED(23),
  ERROR_PENDING_APPROVAL(24),
  ERROR_BLUETOOTH_UNAVAILABLE(25),
  ERROR_LAN_UNAVAILABLE(26),
  ERROR_TICKET_EXPIRED(27),
  ERROR_TOO_MANY_SESSIONS(28),
  ;

  companion object {
    fun fromWireCode(code: Int): TransportErrorCode =
      entries.firstOrNull { it.wireCode == code } ?: ERROR_PROTOCOL_MISMATCH
  }
}
