
package fixture

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.spi.DEFAULT_QUIC_ALPN
import com.betterhv.transport.core.spi.MAX_QUIC_NUMBER
import com.betterhv.transport.core.spi.QuicFlowControlledPort
import com.betterhv.transport.core.spi.QuicEngineProvider
import com.betterhv.transport.core.spi.QuicFailure
import com.betterhv.transport.core.spi.QuicFailureDomain
import com.betterhv.transport.core.spi.QuicInterfaceLease
import com.betterhv.transport.core.spi.QuicPeerTrust
import com.betterhv.transport.core.spi.QuicTlsResult
import com.betterhv.transport.core.spi.registerQuic
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.net.InetAddress

class QuicConsumerTest {
  @Test
  fun independentModuleCanImplementAndRegisterProvider() {
    var opened = false
    val provider = QuicEngineProvider {
      opened = true
      TestPort()
    }
    val runtime = TransportRuntime(TransportConfig.DEFAULT, "fixture", "codec")
    val first = runtime.registerQuic(provider)
    assertThrows(TransportException::class.java) { runtime.registerQuic(provider) }
    first.close()
    runtime.registerQuic(provider, "fixture/2").use {
      first.close()
      assertThrows(TransportException::class.java) { runtime.registerQuic(provider) }
      assertFalse(opened)
    }
    assertThrows(IllegalArgumentException::class.java) { runtime.registerQuic(provider, "invalid alpn") }
  }

  @Test
  fun configurationCopiesIdentityAndAcceptsBothPlatformLeases() {
    val pin = ByteArray(32) { 5 }
    val trust = QuicPeerTrust(byteArrayOf(7), pin, DEFAULT_QUIC_ALPN)
    val result = QuicTlsResult(DEFAULT_QUIC_ALPN, pin, true, false, false)
    pin.fill(0)
    assertEquals(5.toByte(), trust.spkiSha256[0])
    assertEquals(5.toByte(), result.peerSpkiSha256[0])
    for (platform in QuicInterfaceLease.Platform.entries) {
      val lease = QuicInterfaceLease(platform, 1, 123456789L, 8, InetAddress.getLoopbackAddress())
      assertEquals(123456789L, lease.interfaceHandle)
      assertEquals(platform, lease.platform)
    }
    val error = QuicFailure(QuicFailureDomain.APPLICATION, MAX_QUIC_NUMBER, "reset")
    assertEquals(MAX_QUIC_NUMBER, error.rawCode)
  }

  private class TestPort : QuicFlowControlledPort {
    override fun installReceiveBudget(reserve: (Long, Int) -> AutoCloseable) = Unit
    override fun installControlReceiveBudget(reserve: (java.nio.ByteBuffer) -> AutoCloseable) = Unit

    override fun submitPipeAccept(requestId: Long, stream: Long): Int = 0
    override fun submit(requestId: Long, op: Int, target: Long, payload: ByteArray): Int = 0
    override suspend fun nextEvent(timeoutMs: Int): ByteArray? = null
    override fun read(stream: Long, dst: ByteArray, capacity: Int): Int = 0
    override fun close() = Unit
  }
}
