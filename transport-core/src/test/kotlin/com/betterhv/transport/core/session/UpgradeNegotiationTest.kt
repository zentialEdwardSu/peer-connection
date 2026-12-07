package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.UpgradeOptions
import com.betterhv.transport.core.UpgradeProfile
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.HelloData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

class UpgradeNegotiationTest {
  private val pairing = ByteArray(32) { 3 }
  private val codec = DefaultBinaryWireCodec

  @Test
  fun a1FourEndpointCombinationsAndIndependentPipeBit() = runBlocking {
    val variants = listOf(false, true)
    for (newClient in variants) {
      for (newServer in variants) {
        for (pipes in variants) {
          checkEndpoints(newClient, newServer, pipes, legacyFeature = false)
        }
      }
    }
    checkEndpoints(false, false, pipes = true, legacyFeature = true)
    checkEndpoints(false, true, pipes = false, legacyFeature = true)
  }

  @Test
  fun a1AdvertisedOnlyAndContradictoryReplies() {
    val offer = TransportCapabilities(features = FEATURE_LINK_UPGRADE)
    val v41 = TransportConfig(minorMax = 1)
    for ((accept, advertise) in listOf(false to true, true to false, true to true)) {
      val session = customReply(v41, offer) { hello ->
        hello.copy(
          capabilities = TransportCapabilities(features = if (advertise) FEATURE_LINK_UPGRADE else 0),
          acceptedFeatures = if (accept) FEATURE_LINK_UPGRADE else 0,
        )
      }
      assertEquals(accept && advertise, session.capabilities.features and FEATURE_LINK_UPGRADE != 0)
    }
    assertRejected(TransportErrorCode.ERROR_PROTOCOL_MISMATCH) {
      customReply(v41, offer) { it.copy(minor = 0, acceptedFeatures = FEATURE_LINK_UPGRADE) }
    }
    assertRejected(TransportErrorCode.ERROR_PROTOCOL_MISMATCH) {
      customReply(v41, TransportCapabilities()) { it.copy(acceptedFeatures = FEATURE_LINK_UPGRADE) }
    }
    assertRejected(TransportErrorCode.ERROR_PROTOCOL_MISMATCH) {
      customReply(v41, offer) { it.copy(major = 5, acceptedFeatures = FEATURE_LINK_UPGRADE) }
    }
    assertRejected(TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL) {
      customReply(TransportConfig(minorMin = 2, minorMax = 3), offer) { it }
    }
  }

  @Test
  fun a1RuntimeValidatesAndCopiesConfiguration() = runBlocking {
    val magic = "TEST".encodeToByteArray()
    val discovery = "DSCV".encodeToByteArray()
    val config = TransportConfig(
      tcpControlMagic = magic, discoveryMagic = discovery, kdfDomain = "a/other", minorMin = 2, minorMax = 3,
    ).copy(p2pCredentialsLabel = TransportConfig.DEFAULT.p2pCredentialsLabel)
    val runtime = TransportRuntime(config, "s", "c")
    magic[0] = 0
    discovery[0] = 0
    val first = runtime.newClient(this, codec, "c", "C").config
    first.tcpControlMagic[0] = 0
    assertArrayEquals("TEST".encodeToByteArray(), runtime.newClient(this, codec, "c", "C").config.tcpControlMagic)
    assertArrayEquals("DSCV".encodeToByteArray(), first.discoveryMagic)
    assertEquals("a/other/p2p/credentials", first.p2pCredentialsLabel)
    assertEquals(0, first.minorMin)
    assertEquals(1, first.minorMax)
    assertThrows(IllegalArgumentException::class.java) { UpgradeOptions(0) }
    assertThrows(IllegalArgumentException::class.java) { UpgradeOptions(60_001) }
    assertThrows(IllegalArgumentException::class.java) { TransportRuntime(config.copy(version = 3), "s", "c") }
    assertThrows(IllegalArgumentException::class.java) { TransportRuntime(config, "s ".repeat(32), "c") }
    Unit
  }

  private suspend fun CoroutineScope.checkEndpoints(
    newClient: Boolean,
    newServer: Boolean,
    pipes: Boolean,
    legacyFeature: Boolean,
  ) {
    val feature = if (legacyFeature) FEATURE_LINK_UPGRADE else 0
    val runtime = TransportRuntime(TransportConfig(), "svc", "codec")
    val actualClient = if (newClient) runtime.newClient(this, codec, "client", "C", enablePipes = pipes) else
      TransportClient(this, codec, "client", "C", enablePipes = pipes)
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "server"
      override val commands = CommandRegistry<BinaryFrame>()
      override fun capabilities() = TransportCapabilities(features = feature)
      override fun pairings() = PairingKeyStore { PairingKey("client", pairing) }
    }
    val actualServer = if (newServer) runtime.newServer(this, codec, host, 0, 0, pipes) else
      TransportServer(this, codec, host, tcpPort = 0, discoveryPort = 0, enablePipes = pipes)
    val (left, right) = recordingLinks()
    actualServer.use { server ->
      val serverJob = server.accept(right)
      actualClient.handshake(left, PairingKey("server", pairing), TransportCapabilities(features = feature)).use {
        assertTrue(it.connection.probe(3000))
        serverJob.join()
        val expectedMinor = if (newClient && newServer) 1 else 0
        assertEquals(expectedMinor, it.handshake.serverHello.minor)
        assertEquals(pipes, it.connection.supportsPipes)
        val offer = decodeOffer(left, pairing)
        assertEquals(if (newClient) 1 else 0, offer.minorMax)
        assertEquals(newClient || legacyFeature, offer.capabilities.features and FEATURE_LINK_UPGRADE != 0)
        val actual = listOf(left, right).map { link -> link.sent.count(RecordCodec::hasUpgradeFlag) }
        assertEquals(List(2) { expectedMinor }, actual)
        if (newServer) assertEquals(newClient, it.handshake.serverHello.acceptedFeatures and FEATURE_LINK_UPGRADE != 0)
        if (expectedMinor == 0 && !legacyFeature) {
          assertFalse(it.handshake.capabilities.features and FEATURE_LINK_UPGRADE != 0)
        }
      }
    }
  }

  private fun customReply(
    config: TransportConfig,
    features: TransportCapabilities,
    edit: (HelloData.Server) -> HelloData.Server,
  ): ClientSession {
    val replyCodec = object : WireCodec<BinaryFrame> by codec {
      override fun encodeServerHello(hello: HelloData.Server): ByteArray = codec.encodeServerHello(edit(hello))
    }
    val client = ClientHandshake(pairing, "client", features, codec, config = config)
    val server = ServerHandshake(PairingKeyStore { PairingKey("client", pairing) }, features, replyCodec,
      config = TransportConfig(minorMax = 1))
    val profile = UpgradeProfile.create("svc", "codec", UpgradeOptions())
    val flight = server.acceptRegistered(client.start(), null, null, profile)
    return client.completeRegistered(flight.records, profile).first
  }

  private fun assertRejected(code: TransportErrorCode, block: () -> ClientSession) {
    assertEquals(code, assertThrows(HandshakeException::class.java) { block() }.code)
  }
}

internal class UpgradeRecordingLink(private val link: RecordLink) : RecordLink by link {
  val sent = CopyOnWriteArrayList<ByteArray>()
  override suspend fun send(record: ByteArray) {
    sent += record.copyOf()
    link.send(record)
  }
}

internal fun recordingLinks(mtu: Int = 247): Pair<UpgradeRecordingLink, UpgradeRecordingLink> {
  val (left, right) = FakeLink.duplex(mtu)
  return UpgradeRecordingLink(left) to UpgradeRecordingLink(right)
}

private fun decodeOffer(link: UpgradeRecordingLink, pairing: ByteArray): HelloData.Client {
  val records = link.sent.filter { RecordCodec.parse(it).header.isHello }
  val nonce = records.first().copyOfRange(RecordCodec.HEADER_BYTES, RecordCodec.HELLO_HEADER_BYTES)
  val key = SessionKeys.helloKey(pairing, SessionKeys.keyId(pairing), nonce)
  return DefaultBinaryWireCodec.decodeClientHello(RecordCodec.open(key, records))
}
