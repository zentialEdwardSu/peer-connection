
package com.betterhv.transport.core.session

import com.betterhv.transport.core.spi.QuicEngineProvider
import com.betterhv.transport.core.spi.QuicInterfaceLease
import com.betterhv.transport.core.spi.QuicPeerTrust
import com.betterhv.transport.core.spi.QuicTlsResult
import com.betterhv.transport.core.spi.validQuicAlpn
import kotlinx.coroutines.CoroutineScope
import java.net.InetAddress
import java.net.InetSocketAddress

/** An engine, a credential handle and at most one candidate for one upgrade attempt. */
internal class QuicNativeAttempt(
  provider: QuicEngineProvider,
  private val scope: CoroutineScope,
  private val path: QuicInterfaceLease,
  private val client: Boolean,
) : AutoCloseable {
  private val engine = QuicPortSession(provider.open(), scope)
  private var identity = 0L
  private var listener = 0L
  private var configured: QuicPeerTrust? = null
  private var reservedAlpn: String? = null

  class Identity(val caDer: ByteArray, val spkiSha256: ByteArray)

  suspend fun identity(): Identity {
    check(identity == 0L)
    val result = engine.submit(QuicCommand.NEW_ID, 0, byteArrayOf(if (client) 1 else 2))
    identity = result.handle
    val bytes = quicBuffer(result.body)
    val ca = bytes.blob(2..4096)
    if (bytes.remaining() != 32 || identity <= 0) quicMismatch("Invalid QUIC credential response")
    return Identity(ca, ByteArray(32).also(bytes::get))
  }

  suspend fun reserveListener(alpn: String): InetSocketAddress {
    check(!client && identity > 0 && listener == 0L)
    require(validQuicAlpn(alpn))
    val payload = route() + quicBuffer(ByteArray(2)).putShort(0).array() + blob(alpn.encodeToByteArray())
    val event = engine.submit(QuicCommand.RESERVE_LISTENER, identity, payload)
    listener = event.handle
    reservedAlpn = alpn
    val input = quicBuffer(event.body)
    val address = InetAddress.getByAddress(input.blob(4..16))
    if (input.remaining() != 2 || address.address.size !in setOf(4, 16) || listener <= 0) {
      quicMismatch("Invalid QUIC listener endpoint")
    }
    val port = input.short.toUShort().toInt()
    if (port == 0 || !address.address.contentEquals(path.localAddress.address)) {
      quicMismatch("QUIC listener route does not match lease")
    }
    return InetSocketAddress(path.localAddress, port)
  }

  suspend fun configure(trust: QuicPeerTrust, streams: Int, bytes: Long) {
    check(configured == null && identity > 0 && (client || trust.alpn == reservedAlpn))
    require(streams > 0 && bytes > 0)
    val flow = quicBuffer(ByteArray(12)).putInt(streams).putLong(bytes).array()
    val credentials = blob(trust.caDer) + trust.spkiSha256 + blob(trust.alpn.encodeToByteArray()) + flow
    engine.submit(QuicCommand.CONFIGURE, if (client) identity else listener, credentials)
    configured = trust
  }

  suspend fun connect(link: LinkRoute, endpoint: InetSocketAddress? = null): MultiplexedLink = try {
    establish(link, endpoint)
  } catch (error: Throwable) {
    engine.close()
    throw error
  }

  private suspend fun establish(link: LinkRoute, endpoint: InetSocketAddress?): MultiplexedLink {
    val trust = checkNotNull(configured)
    val event = if (client) {
      require(endpoint != null && !endpoint.isUnresolved && endpoint.port in 1..65535)
      val addr = blob(endpoint.address.address)
      val port = quicBuffer(ByteArray(2)).putShort(endpoint.port.toShort()).array()
      engine.submit(QuicCommand.DIAL, identity, route() + addr + port)
    } else {
      require(endpoint == null)
      val accepted = engine.receive() ?: quicAuthenticationFailed()
      if (accepted.kind != QuicEventKind.ACCEPTED || accepted.parent != listener) quicAuthenticationFailed()
      accepted
    }
    if (event.handle <= 0 || event.body.size < 37) quicAuthenticationFailed()
    val input = quicBuffer(event.body)
    val pin = ByteArray(32).also(input::get)
    val alpn = input.blob(1..255).decodeToString(throwOnInvalidSequence = true)
    if (input.hasRemaining() || alpn != trust.alpn || !java.security.MessageDigest.isEqual(pin, trust.spkiSha256)) {
      quicAuthenticationFailed()
    }
    engine.ensureOpen()
    // ABI v1 emits DIAL OK/ACCEPTED only after full mTLS with resumption and 0-RTT disabled.
    return QuicLink(engine, scope, link, event.handle, client, QuicTlsResult(alpn, pin, true, false, false))
  }

  private fun route(): ByteArray {
    val platform = when (path.platform) {
      QuicInterfaceLease.Platform.WINDOWS_LUID -> 1
      QuicInterfaceLease.Platform.ANDROID_NETWORK -> 2
    }
    require(path.token > 0 && path.interfaceHandle != 0L)
    val header = quicBuffer(ByteArray(21))
      .put(platform.toByte()).putLong(path.token).putLong(path.interfaceHandle).putInt(path.scopeIndex)
    return header.array() + blob(path.localAddress.address)
  }

  override fun close() = engine.close()
}

private fun blob(bytes: ByteArray): ByteArray = quicBuffer(ByteArray(4 + bytes.size))
  .putInt(bytes.size).put(bytes).array()

private fun java.nio.ByteBuffer.blob(allowed: IntRange): ByteArray {
  if (remaining() < 4) quicMismatch("Missing QUIC engine blob size")
  val size = int
  if (size !in allowed || size > remaining()) quicMismatch("Invalid QUIC engine blob size")
  return ByteArray(size).also(::get)
}
