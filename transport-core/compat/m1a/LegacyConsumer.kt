import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.lan.LanDiscoveryCodec
import com.betterhv.transport.core.lan.SessionTicketCodec
import com.betterhv.transport.core.session.ClientHandshake
import com.betterhv.transport.core.session.CommandRegistry
import com.betterhv.transport.core.session.ConnectedPeer
import com.betterhv.transport.core.session.Notification
import com.betterhv.transport.core.session.PairingKey
import com.betterhv.transport.core.session.PairingKeyStore
import com.betterhv.transport.core.session.RecordLink
import com.betterhv.transport.core.session.ServerHandshake
import com.betterhv.transport.core.session.TransportClient
import com.betterhv.transport.core.session.TransportHost
import com.betterhv.transport.core.session.TransportServer
import com.betterhv.transport.core.session.unaryCommand
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DiscoveryData
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.nio.file.Files
import java.nio.file.Path
import java.util.HexFormat
import java.util.concurrent.CopyOnWriteArrayList

private val codec = LegacyJava.verify()
private val pairing = ByteArray(32) { it.toByte() }
private val clientKey = PairingKey("client", pairing)
private val serverKey = PairingKey("server", pairing)
private val command = unaryCommand(90, { n: String -> frame(90, n) }, ::value, { n: String -> frame(91, n) }, ::value)
private val notification = object : Notification<BinaryFrame, String> {
  override val tag = 92
  override fun encode(value: String) = frame(tag, value)
  override fun decode(frame: BinaryFrame) = value(frame)
}

private fun frame(tag: Int, data: String) = BinaryFrame(tag, data.encodeToByteArray())
private fun value(frame: BinaryFrame) = frame.payload.decodeToString()
private fun sha(bytes: ByteArray) = HexFormat.of().formatHex(TransportCrypto.sha256(bytes))

fun main(args: Array<String>) {
  println("core=${TransportConfig::class.java.protectionDomain.codeSource.location}")
  if (args[0] == "golden") {
    golden()
    return
  }
  if (args[0] == "server" || args[0] == "client") golden(printEvidence = false)
  runBlocking {
    withTimeout(90000) {
      when (args[0]) {
        "consumer" -> consumer()
        "server" -> serve(Path.of(args[1]), args[2] == "new")
        "client" -> dial(Path.of(args[1]), args[2] == "new")
        else -> error("Unknown fixture role")
      }
    }
  }
}

private class Host : TransportHost<BinaryFrame> {
  val notice = CompletableDeferred<String>()
  override val deviceId = "server"
  override val commands = CommandRegistry<BinaryFrame>().apply {
    register(command) { _, input -> input.uppercase() }
    subscribe(notification) { _, input -> notice.complete(input) }
    handlePipe("echo") { _, pipe ->
      pipe.write(checkNotNull(pipe.read()).reversedArray())
      check(pipe.read() == null)
      pipe.closeWrite()
    }
  }
  override fun capabilities() = TransportCapabilities()
  override fun pairings() = PairingKeyStore { clientKey }
}

private suspend fun CoroutineScope.consumer() {
  val default = TransportConfig(lanPort = 45678)
  val (m0, m1, version, domain, tcp, disc, udp, lan, prefix, label, major, min, max) = default
  val copy = default.copy(lanPort = 45679)
  check(m0 == 78.toByte() && m1 == 76.toByte() && version == 4 && domain == "notelink/v4")
  check(tcp.decodeToString() == "NLC4" && disc.decodeToString() == "NLD4" && udp == 39818 && lan == 45678)
  check(prefix == "DIRECT-BH-" && label == "notelink/v4/p2p/credentials" && major == 4 && min == 0 && max == 0)
  check(copy.lanPort == 45679)
  val host = Host()
  val (dialer, listener) = FakeLink.duplex()
  TransportServer(this, codec, host, tcpPort = 0, discoveryPort = 0, enablePipes = true).use { server ->
    val accepted = server.accept(listener)
    val client = TransportClient(this, codec, deviceId = "client", deviceName = "legacy", enablePipes = true)
    client.handshake(dialer, serverKey).use { peer ->
      accepted.join()
      val (extra, discard) = FakeLink.duplex()
      val attached = peer.connection.attach(extra, peer.connection.session.linkCipher("fixture", ByteArray(32), 247))
      check(attached.isActive)
      // Keep the original link for the legacy business path.
      discard.close()
      attached.join()
      operations(peer)
      check(host.notice.await() == "notice")
      check(peer.handshake.serverHello.minor == 0)
    }
  }
  println("consumer=PASS java/kotlin constructors/defaults/components/copy/handshake/attach/job/RPC/notify/pipe/close")
}

private suspend fun operations(peer: ConnectedPeer<BinaryFrame>) {
  check(peer.connection.probe(10000))
  println("probe=PASS")
  check(peer.call(command, "mixed") == "MIXED")
  println("rpc=PASS")
  check(peer.notify(notification, "notice"))
  peer.openPipe("echo").use { pipe ->
    pipe.write(byteArrayOf(1, 2, 3))
    pipe.closeWrite()
    check(checkNotNull(pipe.read()).contentEquals(byteArrayOf(3, 2, 1)))
    check(pipe.read() == null)
  }
  println("pipe=PASS")
}

private suspend fun CoroutineScope.serve(directory: Path, new: Boolean) {
  val host = Host()
  val legacy = { TransportServer(this, codec, host, tcpPort = 0, discoveryPort = 0, enablePipes = true) }
  @Suppress("UNCHECKED_CAST")
  val server = if (new) runtimeMethod("newServer").invoke(runtime(), this, codec, host, 0, 0, true)
    as TransportServer<BinaryFrame> else legacy()
  server.use {
    val link = TraceLink(FixtureLink(directory, "server", "client"))
    waitForRole(directory, "client")
    Files.createFile(directory.resolve("server.started"))
    it.accept(link).join()
    println("server-handshake=complete")
    check(host.notice.await() == "notice")
    println("server-notify=PASS")
    link.closed.await()
    trace(link.received, link.sent)
  }
}

private suspend fun CoroutineScope.dial(directory: Path, new: Boolean) {
  val client = if (new) runtimeClient() else
    TransportClient(this, codec, deviceId = "client", deviceName = "legacy", enablePipes = true)
  val link = TraceLink(FixtureLink(directory, "client", "server"))
  Files.createFile(directory.resolve("client.started"))
  waitForRole(directory, "server")
  client.handshake(link, serverKey, timeoutMillis = 30000).use { peer ->
    check(peer.handshake.serverHello.minor == 0)
    println("client-handshake=PASS")
    operations(peer)
  }
  trace(link.sent, link.received)
}

private suspend fun waitForRole(directory: Path, role: String) {
  while (!Files.exists(directory.resolve("$role.started"))) delay(5)
}

/** Ordered byte-for-byte test carrier between separate JVMs. A marker publishes each complete record. */
private class FixtureLink(private val directory: Path, private val local: String, private val remote: String) :
  RecordLink {
  override val label = "fixture"
  override val maxRecordBytes = 247
  private var sendIndex = 0
  private var receiveIndex = 0
  @Volatile private var closed = false

  override suspend fun send(record: ByteArray) {
    check(!closed && record.size <= maxRecordBytes)
    val name = "$local-${sendIndex++}"
    Files.write(directory.resolve("$name.record"), record)
    Files.createFile(directory.resolve("$name.ready"))
  }

  override suspend fun receive(): ByteArray? {
    val name = "$remote-$receiveIndex"
    val ready = directory.resolve("$name.ready")
    while (!Files.exists(ready)) {
      if (closed || Files.exists(directory.resolve("$remote.closed")) && !Files.exists(ready)) return null
      delay(5)
    }
    receiveIndex++
    return Files.readAllBytes(directory.resolve("$name.record"))
  }

  @Synchronized
  override fun close() {
    if (closed) return
    closed = true
    Files.createFile(directory.resolve("$local.closed"))
  }
}

@Suppress("UNCHECKED_CAST")
private fun CoroutineScope.runtimeClient(): TransportClient<BinaryFrame> =
  runtimeMethod("newClient").invoke(runtime(), this, codec, "client", "legacy", CommandRegistry<BinaryFrame>(), true)
    as TransportClient<BinaryFrame>

private fun runtimeClass(): Class<*> = Class.forName("com.betterhv.transport.core.TransportRuntime")
private fun runtimeMethod(name: String) = runtimeClass().methods.single { it.name == name }
private fun runtime(): Any {
  val options = Class.forName("com.betterhv.transport.core.UpgradeOptions")
  return runtimeClass().getConstructor(TransportConfig::class.java, String::class.java, String::class.java, options)
    .newInstance(TransportConfig(), "example", "binary", options.getConstructor().newInstance())
}

private class TraceLink(private val delegate: RecordLink) : RecordLink by delegate {
  val sent = CopyOnWriteArrayList<ByteArray>()
  val received = CopyOnWriteArrayList<ByteArray>()
  val closed = CompletableDeferred<Unit>()
  override suspend fun send(record: ByteArray) {
    sent += record
    delegate.send(record)
  }
  override suspend fun receive(): ByteArray? = delegate.receive()?.also { received += it }
  override fun close() {
    delegate.close()
    closed.complete(Unit)
  }
}

private fun trace(request: List<ByteArray>, response: List<ByteArray>) {
  check((request + response).none { it[3].toInt() and 64 != 0 })
  val clientRecords = request.filter { RecordCodec.parse(it).header.isHello }
  val serverRecords = response.filter { RecordCodec.parse(it).header.isHello }
  val cNonce = clientRecords.first().copyOfRange(28, 44)
  val sNonce = serverRecords.first().copyOfRange(28, 44)
  val cKey = SessionKeys.helloKey(pairing, SessionKeys.keyId(pairing), cNonce)
  val sKey = SessionKeys.replyKey(pairing, cNonce, sNonce)
  val offer = codec.decodeClientHello(RecordCodec.open(cKey, clientRecords))
  val answer = codec.decodeServerHello(RecordCodec.open(sKey, serverRecords))
  check(answer.minor == 0 && answer.acceptedFeatures and (1 shl 29) == 0)
  check((offer.capabilities.features and (1 shl 29) != 0) == (offer.minorMax == 1))
  val flags = (request + response).map { it[3].toInt() and 255 }.toSortedSet()
  check(flags.containsAll(listOf(1, 3, 7, 33)))
  println("trace=PASS offer=${offer.major}:[${offer.minorMin},${offer.minorMax}] features=${offer.capabilities.features}" +
    " answer=${answer.major}.${answer.minor} accepted=${answer.acceptedFeatures} flags=$flags upgradeRecords=0")
}

private fun golden(printEvidence: Boolean = true) {
  val client = ClientHandshake(pairing, "client", TransportCapabilities(), codec, clock = { 1000L },
    randomBytes = { length -> ByteArray(length) { 0x21 } }, maxFragmentBody = 48)
  val server = ServerHandshake(PairingKeyStore { clientKey }, TransportCapabilities(), codec, clock = { 1000L },
    randomBytes = { length -> ByteArray(length) { 0x32 } }, maxFragmentBody = 48)
  val hello = client.start()
  val (reply, _) = server.accept(hello)
  val session = client.complete(reply)
  val discovery = LanDiscoveryCodec.encode(1, DiscoveryData(probeNonce = ByteArray(8) { 0x43 }), codec)
  val ticket = SessionTicketData(1, session.sessionId, "server", "client", 5000, 4567, ByteArray(16) { 0x54 })
  val sealed = SessionTicketCodec.seal(pairing, ticket, codec)
  val opened = SessionTicketCodec.open(pairing, sealed, codec)
  val ticketPlaintext = codec.encodeTicket(opened)
  check(ticketPlaintext.contentEquals(codec.encodeTicket(ticket)))
  val normalizedTicket = sealed.copyOfRange(0, 13) + ticketPlaintext
  val nonce = ByteArray(12) { 0x65 }
  val ticketKey = SessionKeys.ticketKey(pairing, session.sessionId)
  val frozenTicket = sealed.copyOfRange(0, 13) + nonce +
    TransportCrypto.encrypt(ticketKey, nonce, ticketPlaintext, sealed.copyOfRange(0, 11))
  check(codec.encodeTicket(SessionTicketCodec.open(pairing, frozenTicket, codec)).contentEquals(ticketPlaintext))
  if (!printEvidence) return
  val keys = session.keys
  val results = listOf(hello, reply, listOf(discovery), listOf(normalizedTicket), listOf(frozenTicket),
    listOf(keys.directionKey(Direction.C2S), keys.directionKey(Direction.S2C), keys.ticketKey))
  for ((index, group) in results.withIndex()) {
    println("golden[$index]=${group.joinToString(",") { "${it.size}:${sha(it)}" }}")
  }
}
