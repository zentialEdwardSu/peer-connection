package com.betterhv.transport.core.session

import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.lan.SessionTicketCodec
import com.betterhv.transport.core.lan.UpgradeTcpResolver
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.SessionTicketData
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.Socket
import java.net.SocketException
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

class TcpUpgradeTicketTest {
  @Before
  fun reportWorker() = reportUpgradeWorker()

  @Test
  fun b5WrongTicketsDoNotClaimAuthorizationAndValidNonceCanOnlyWinOnce() = runBlocking {
    withUpgradePeers { peers ->
      val server = peers.server
      val psk = ByteArray(32) { 7 }
      val pairing = PairingKey("client", psk)
      val nonce = ByteArray(16) { 79 }
      val resolver = UpgradeTcpResolver("server", DefaultBinaryWireCodec) { it == pairing }
      resolver.register(server)
      val claimed = AtomicBoolean()
      resolver.listener(server, pairing, UpgradeListenBinding(testLoopbackIp)).use { listener ->
        val acceptance = async {
          listener.accept { it.connectionNonce.contentEquals(nonce) && claimed.compareAndSet(false, true) }
        }
        val ticket = SessionTicketData(
          1, SessionKeys.sessionIdBytes(server.session.sessionId), "server", "client",
          System.currentTimeMillis() + 30_000, listener.port, nonce,
        )
        val invalid = listOf(
          ticket.copy(expiresAtMs = 1),
          ticket.copy(listenerDeviceId = "wrong"),
          ticket.copy(peerDeviceId = "wrong"),
          ticket.copy(sessionId = ByteArray(8) { 9 }),
          ticket.copy(listenerPort = if (listener.port == 65_535) 1 else listener.port + 1),
          ticket.copy(connectionNonce = ByteArray(16) { 9 }),
        )
        val encoded = invalid.map { SessionTicketCodec.seal(psk, it) }
        val badKey = SessionTicketCodec.seal(ByteArray(32) { 11 }, ticket)
        for (bad in encoded + badKey + legacyControl()) {
          assertTrue(rejected(listener.port, bad))
          assertTrue(!claimed.get())
        }
        val valid = SessionTicketCodec.seal(psk, ticket)
        val first = async { readSalt(listener.port, valid) }
        val second = async { readSalt(listener.port, valid) }
        val accepted = withTimeout(5000) { acceptance.await() }
        listener.close()
        accepted.link.close()
        val results = listOfNotNull(first.await(), second.await())
        assertEquals(1, results.size)
        assertArrayEquals(accepted.salt, results.single())
        assertTrue(claimed.get())
        assertEquals(2, ping(server))
        assertEquals(0, server.upgradeRoutes().single().route.generation)
      }
      resolver.remove(server)
    }
  }

  private fun legacyControl(): List<ByteArray> {
    val header = RecordCodec.Header(
      flags = RecordCodec.FLAG_PAIRING, keyId = 0, sessionId = 0, streamId = 0, messageId = 1,
    )
    val pairing = RecordCodec.sealClear(header, byteArrayOf(1), 1024).single()
    val hello = RecordCodec.seal(
      ByteArray(32), header.copy(flags = RecordCodec.FLAG_ENCRYPTED or RecordCodec.FLAG_HELLO),
      byteArrayOf(1), 1024, ByteArray(RecordCodec.HELLO_NONCE_BYTES),
    ).single()
    val magic = "NLC4".encodeToByteArray()
    return listOf(pairing, hello).map { magic + ByteBuffer.allocate(4).putInt(it.size).array() + it }
  }

  private suspend fun rejected(port: Int, bytes: ByteArray): Boolean = readSalt(port, bytes) == null

  private suspend fun readSalt(port: Int, bytes: ByteArray): ByteArray? = withContext(Dispatchers.IO) {
    try {
      Socket(testLoopbackIp, port).use { socket ->
        socket.soTimeout = 5000
        socket.getOutputStream().apply { write(bytes); flush() }
        socket.getInputStream().readNBytes(16).takeIf { it.size == 16 }
      }
    } catch (_: SocketException) {
      null
    }
  }
}
