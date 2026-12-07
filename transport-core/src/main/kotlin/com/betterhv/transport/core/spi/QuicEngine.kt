
package com.betterhv.transport.core.spi

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.TransportRuntime
import java.net.InetAddress
import java.nio.ByteBuffer

const val DEFAULT_QUIC_ALPN = "peer-transport/1"
const val MAX_QUIC_NUMBER = (1L shl 62) - 1

/** An adapter keeps the platform object alive until every engine callback using this lease completes. */
class QuicInterfaceLease(
  val platform: Platform,
  val token: Long,
  val interfaceHandle: Long,
  val scopeIndex: Int,
  val localAddress: InetAddress,
) {
  enum class Platform { WINDOWS_LUID, ANDROID_NETWORK }
}

enum class QuicFailureDomain { APPLICATION, TRANSPORT, TLS, OS, PATH, ENGINE }

class QuicFailure(val domain: QuicFailureDomain, val rawCode: Long, message: String) :
  TransportException(errorCode(domain, rawCode), message) {
  init {
    require(domain != QuicFailureDomain.APPLICATION || rawCode in 0..MAX_QUIC_NUMBER)
  }

  companion object {
    private fun errorCode(domain: QuicFailureDomain, rawCode: Long): TransportErrorCode = when (domain) {
      QuicFailureDomain.APPLICATION -> TransportErrorCode.entries.firstOrNull {
        rawCode == it.wireCode.toLong() && rawCode > 0
      } ?: TransportErrorCode.ERROR_STREAM_RESET
      QuicFailureDomain.TLS -> TransportErrorCode.ERROR_AUTHENTICATION_FAILED
      QuicFailureDomain.PATH, QuicFailureDomain.OS, QuicFailureDomain.TRANSPORT ->
        TransportErrorCode.ERROR_CONNECTION_REFUSED
      QuicFailureDomain.ENGINE -> TransportErrorCode.ERROR_INTERNAL
    }
  }
}

/** TLS uses this attempt's private trust anchor exclusively and requires a peer certificate. */
class QuicPeerTrust(caDer: ByteArray, spkiSha256: ByteArray, val alpn: String) {
  private val ca = caDer.copyOf()
  private val pin = spkiSha256.copyOf()
  val caDer: ByteArray get() = ca.copyOf()
  val spkiSha256: ByteArray get() = pin.copyOf()
  val serverName: String get() = "peer-transport.invalid"

  init {
    require(ca.isNotEmpty() && pin.size == 32)
    require(validQuicAlpn(alpn))
  }
}

internal fun validQuicAlpn(alpn: String): Boolean =
  alpn.length in 1..255 && alpn.all { it in '!'..'~' }

/** Result of TLS chain, time, EKU, server name and peer SPKI verification. */
class QuicTlsResult(
  val alpn: String,
  peerSpkiSha256: ByteArray,
  val mutuallyAuthenticated: Boolean,
  val resumed: Boolean,
  val earlyData: Boolean,
) {
  private val pin = peerSpkiSha256.copyOf()
  val peerSpkiSha256: ByteArray get() = pin.copyOf()
}

/** Native request completions and connection/stream callbacks arrive in order via nextEvent. */
interface QuicEnginePort : AutoCloseable {
  fun submit(requestId: Long, op: Int, target: Long, payload: ByteArray): Int
  suspend fun nextEvent(timeoutMs: Int): ByteArray?
  fun read(stream: Long, dst: ByteArray, capacity: Int): Int
  override fun close()
}

fun interface QuicEngineProvider {
  fun open(): QuicEnginePort
}

/** Registers a deferred provider. Capability advertisement requires a qualified native adapter. */
fun TransportRuntime.registerQuic(provider: QuicEngineProvider, alpn: String = DEFAULT_QUIC_ALPN): AutoCloseable =
  installQuic(provider, alpn)

/** Receive credit covers each pending native copy until transfer or engine shutdown. */
interface QuicFlowControlledPort : QuicEnginePort {
  /** The general receive allocator applies to nonzero physical streams. */
  fun installReceiveBudget(reserve: (physicalStreamId: Long, bytes: Int) -> AutoCloseable)

  /**
   * Invoke in wire order before retaining Stream 0 data, using a view over the indicated bytes.
   * The allocator leaves the view position unchanged. On refusal, terminate without retaining the indication.
   * Close the claim after all bytes in that indication have been transferred or discarded.
   */
  fun installControlReceiveBudget(reserve: (ByteBuffer) -> AutoCloseable)

  /**
   * Atomically reject with status 14 if bytes are pending beyond the bytes already read.
   * Otherwise queue the Accept byte as a SEND with its normal terminal completion.
   */
  fun submitPipeAccept(requestId: Long, stream: Long): Int
}
