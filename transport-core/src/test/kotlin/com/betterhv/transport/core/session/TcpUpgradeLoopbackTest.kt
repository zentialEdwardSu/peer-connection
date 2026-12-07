package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.UpgradeOptions
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.lan.TcpRecordLink
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.TransportCapabilities
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class TcpUpgradeLoopbackTest {
  @Before
  fun reportWorker() = reportUpgradeWorker()

  @Test
  fun b1BothDialRolesAndBothProposersRetainDirectionsAndStreams() = runBlocking {
    for (listener in UpgradeListener.entries) {
      for (clientProposes in listOf(false, true)) {
        withUpgradePeers { peers ->
          val client = peers.client
          val server = peers.server
          val originalId = client.session.sessionId
          assertEquals(originalId, server.session.sessionId)
          assertEquals("server", client.peerDeviceId)
          assertEquals("client", server.peerDeviceId)
          assertEquals(1, ping(client))
          assertEquals(2, ping(server))
          val incoming = if (clientProposes) client else server
          incoming.tcpUpgrade().request(TcpUpgradePlan(TcpUpgradeMode.LAN, listener))
          awaitUpgrade { client.upgradeRoutes().firstOrNull()?.route?.generation == 1L }
          awaitUpgrade { server.upgradeRoutes().firstOrNull()?.route?.generation == 1L }
          assertEquals(originalId, client.session.sessionId)
          assertEquals(originalId, server.session.sessionId)
          assertEquals(3, ping(client))
          assertEquals(4, ping(server))
          assertTrue(client.notify(BinaryFrame(TEST_NOTICE, byteArrayOf(9))))
          assertTrue(server.notify(BinaryFrame(TEST_NOTICE, byteArrayOf(8))))
          assertArrayEquals(byteArrayOf(9), peers.serverNotice.await())
          assertArrayEquals(byteArrayOf(8), peers.clientNotice.await())
          echoPipe(client)
          echoPipe(server)
          assertDirection(client, peers.clientDriver, Direction.C2S, Direction.S2C)
          assertDirection(server, peers.serverDriver, Direction.S2C, Direction.C2S)
        }
      }
    }
  }

  @Test
  fun b2SameLabelSelectsNewRouteAndOldExchangeDrainsBeforeClosing() = runBlocking {
    val release = CompletableDeferred<Unit>()
    val handler = CompletableDeferred<Unit>()
    withUpgradePeers(oldTcp = true, slow = {
      handler.complete(Unit)
      release.await()
    }) { peers ->
      val old = peers.client.upgradeRoutes().single()
      val before = async {
        peers.client.open(PeerConnection.LABEL_LAN).use { it.request(BinaryFrame(TEST_SLOW)) }
      }
      handler.await()
      val route = peers.client.tcpUpgrade().request(TcpUpgradePlan(TcpUpgradeMode.LAN, UpgradeListener.RESPONDER))
      assertEquals(old.route.linkLabel, route.linkLabel)
      assertTrue(old.route.instanceId < route.instanceId)
      assertEquals(LinkState.Draining, old.state)
      assertFalse(old.done.isCompleted)
      assertEquals(PeerConnection.LABEL_LAN, peers.client.links.value.single())
      assertEquals(3, ping(peers.client))
      release.complete(Unit)
      assertEquals(TEST_SLOW + 1, before.await().tag)
      withTimeout(5000) { old.done.join() }
      assertEquals(LinkState.Closed, old.state)
      assertTrue(peers.client.hasLink(PeerConnection.LABEL_LAN))
    }
  }

  @Test
  fun b3SuspendedRestoresByReverseTcpWithoutNewHandshake() = runBlocking {
    val driver = LoopbackUpgradeDriver().also { it.dialGate = CompletableDeferred() }
    withUpgradePeers(serverDriver = driver, oldTcp = true) { peers ->
      val before = peers.client.session.sessionId
      val upgrade = async {
        peers.client.tcpUpgrade().request(TcpUpgradePlan(TcpUpgradeMode.LAN, UpgradeListener.INITIATOR))
      }
      driver.dialStarted.await()
      peers.oldClient.close()
      awaitUpgrade { peers.client.upgradeState == UpgradeConnectionState.Suspended }
      awaitUpgrade { peers.server.upgradeState == UpgradeConnectionState.Suspended }
      assertTrue(peers.client.isOpen)
      assertTrue(peers.client.links.value.isEmpty())
      assertFalse(peers.client.hasLink(PeerConnection.LABEL_LAN))
      assertFalse(peers.client.probe(100))
      assertFalse(peers.client.notify(BinaryFrame(TEST_NOTICE)))
      assertEquals(
        TransportErrorCode.ERROR_CONNECTION_REFUSED,
        assertThrows(ExchangeException::class.java) { peers.client.open() }.code,
      )
      val pipeFailure = runCatching { peers.client.openPipe("echo") }.exceptionOrNull()
      assertEquals(TransportErrorCode.ERROR_CONNECTION_REFUSED, (pipeFailure as ExchangeException).code)
      checkNotNull(driver.dialGate).complete(Unit)
      upgrade.await()
      assertEquals(before, peers.client.session.sessionId)
      assertEquals(UpgradeConnectionState.Active, peers.client.upgradeState)
      assertEquals(1, ping(peers.client))
      assertEquals(2, ping(peers.server))
    }
  }

  @Test
  fun b3MonotonicGraceExpiresAtBoundaryWithoutRevival() = runBlocking {
    for (grace in listOf(1L, 45_000L, 60_000L)) {
      val fake = AtomicLong(500)
      val blocker = LoopbackUpgradeDriver().also { it.dialGate = CompletableDeferred() }
      withUpgradePeers(clientDriver = blocker, grace = grace, clock = fake::get) { peers ->
        val coordinator = peers.client.tcpUpgrade()
        val upgrade = async {
          runCatching { coordinator.request(TcpUpgradePlan(TcpUpgradeMode.LAN, UpgradeListener.RESPONDER)) }
        }
        blocker.dialStarted.await()
        peers.oldClient.close()
        awaitUpgrade { peers.client.upgradeState == UpgradeConnectionState.Suspended }
        fake.addAndGet(grace - 1)
        coordinator.checkDeadline()
        assertTrue(peers.client.isOpen)
        fake.incrementAndGet()
        coordinator.checkDeadline()
        peers.client.awaitClosed()
        assertEquals(
          TransportErrorCode.ERROR_CONNECTION_TIMEOUT,
          (upgrade.await().exceptionOrNull() as com.betterhv.transport.core.TransportException).code,
        )
        fake.incrementAndGet()
        checkNotNull(blocker.dialGate).complete(Unit)
        assertFalse(peers.client.isOpen)
        assertTrue(peers.client.links.value.isEmpty())
      }
    }
    assertThrows(IllegalArgumentException::class.java) { UpgradeOptions(0) }
    assertThrows(IllegalArgumentException::class.java) { UpgradeOptions(60_001) }
    Unit
  }

  @Test
  fun b3OnlyLastReadyLossSuspendsAndSecondLossDoesNotExtendGrace() = runBlocking {
    val fake = AtomicLong()
    val blocker = LoopbackUpgradeDriver().also { it.dialGate = CompletableDeferred() }
    withUpgradePeers(clientDriver = blocker, clock = fake::get) { peers ->
      val (left, right) = FakeLink.duplex()
      val salt = ByteArray(32) { 8 }
      val leftJob = peers.client.attach(left, peers.client.session.linkCipher("backup", salt, left.maxRecordBytes))
      peers.server.attach(right, peers.server.session.linkCipher("backup", salt, right.maxRecordBytes))
      val coordinator = peers.client.tcpUpgrade()
      val result = async {
        runCatching { coordinator.request(TcpUpgradePlan(TcpUpgradeMode.LAN, UpgradeListener.RESPONDER)) }
      }
      blocker.dialStarted.await()
      fake.set(20_000)
      peers.oldClient.close()
      awaitUpgrade { peers.client.links.value.size == 1 }
      assertEquals(UpgradeConnectionState.Armed, peers.client.upgradeState)
      assertFalse(leftJob.isCompleted)
      fake.set(44_999)
      left.close()
      awaitUpgrade { peers.client.upgradeState == UpgradeConnectionState.Suspended }
      coordinator.checkDeadline()
      assertTrue(peers.client.isOpen)
      fake.set(45_001)
      coordinator.checkDeadline()
      assertTrue(result.await().isFailure)
      peers.client.awaitClosed()
      assertEquals(UpgradeConnectionState.Closed, peers.client.upgradeState)
    }
  }

  private fun assertDirection(
    peer: PeerConnection<BinaryFrame>,
    driver: LoopbackUpgradeDriver,
    direction: Direction,
    reverse: Direction,
  ) {
    val first = driver.sent.first()
    val nonce = checkNotNull(driver.nonce)
    val salt = checkNotNull(driver.salt)
    val key = peer.session.keys.linkKey(direction, PeerConnection.LABEL_TCP, nonce + salt)
    val payload = RecordCodec.open(key, listOf(first))
    assertEquals(UpgradeOpcode.ATTACH, UpgradeCodecV1.decode(payload).opcode)
    for ((way, salts) in listOf(reverse to (nonce + salt), direction to (salt + nonce))) {
      val wrong = peer.session.keys.linkKey(way, PeerConnection.LABEL_TCP, salts)
      assertThrows(RecordCodec.RecordException::class.java) { RecordCodec.open(wrong, listOf(first)) }
    }
  }
}

internal val testLoopbackIp: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
internal fun reportUpgradeWorker() = println("Upgrade test JVM PID ${ProcessHandle.current().pid()}")
internal const val TEST_NOTICE = 80
internal const val TEST_SLOW = 90

internal class LoopbackUpgradeDriver : TcpUpgradeDriver {
  var impact = UpgradeNetworkImpact(false, true, true)
  var inspectImpact: () -> UpgradeNetworkImpact = { impact }
  var dialGate: CompletableDeferred<Unit>? = null
  var listenGate: CompletableDeferred<Unit>? = null
  var ignoreListenCancellation = false
  var ignoreDialCancellation = false
  var afterListenGate: () -> Unit = {}
  var onLeaseClose: () -> Unit = {}
  var trackedListener = false
  val listenerPort = CompletableDeferred<Int>()
  var beforeSend: suspend (Int, RecordLink) -> Unit = { _, _ -> }
  var mutate: (Int, ByteArray) -> ByteArray = { _, bytes -> bytes }
  var decorate: (RecordLink, ByteArray) -> RecordLink = { link, _ -> link }
  val dialStarted = CompletableDeferred<Unit>()
  val listenerStarted = CompletableDeferred<Unit>()
  val listeners = AtomicInteger()
  val dials = AtomicInteger()
  val openLeases = AtomicInteger()
  val sent = CopyOnWriteArrayList<ByteArray>()
  @Volatile var nonce: ByteArray? = null
  @Volatile var salt: ByteArray? = null
  override var modes: Int = 1

  override fun preflight(plan: TcpUpgradePlan, listener: Boolean): UpgradeNetworkImpact = inspectImpact()

  override suspend fun prepareListener(plan: TcpUpgradePlan): UpgradeListenBinding {
    listeners.incrementAndGet()
    listenerStarted.complete(Unit)
    return if (ignoreListenCancellation) withContext(NonCancellable) { makeListenBinding() }
    else makeListenBinding()
  }

  private suspend fun makeListenBinding(): UpgradeListenBinding {
    listenGate?.await()
    val factory: (() -> ServerSocket)? = if (trackedListener) {
      { ServerSocket(0, 4, testLoopbackIp).also { listenerPort.complete(it.localPort) } }
    } else null
    val binding = UpgradeListenBinding(testLoopbackIp, lease = lease(), newListener = factory)
    afterListenGate()
    return binding
  }

  override suspend fun dialBinding(
    plan: TcpUpgradePlan,
    address: ByteArray,
    credentials: UpgradeCredentials?,
  ): UpgradeDialBinding {
    dials.incrementAndGet()
    dialStarted.complete(Unit)
    if (ignoreDialCancellation) withContext(NonCancellable) { dialGate?.await() }
    else dialGate?.await()
    return UpgradeDialBinding(InetAddress.getByAddress(address), testLoopbackIp, lease())
  }

  override fun candidateCarrier(link: RecordLink, dialerNonce: ByteArray, listenerSalt: ByteArray): RecordLink {
    nonce = dialerNonce
    salt = listenerSalt
    val carrier = decorate(link, dialerNonce + listenerSalt)
    return object : RecordLink by carrier {
      override suspend fun send(record: ByteArray) {
        val payload = mutate(sent.size + 1, record)
        sent += payload.copyOf()
        beforeSend(sent.size, link)
        carrier.send(payload)
      }
    }
  }

  private fun lease(): AutoCloseable {
    openLeases.incrementAndGet()
    return AutoCloseable {
      onLeaseClose()
      openLeases.decrementAndGet()
    }
  }
}

internal class UpgradeTestPeers(
  val client: PeerConnection<BinaryFrame>,
  val server: PeerConnection<BinaryFrame>,
  val oldClient: RecordLink,
  val clientDriver: LoopbackUpgradeDriver,
  val serverDriver: LoopbackUpgradeDriver,
  val clientNotice: CompletableDeferred<ByteArray>,
  val serverNotice: CompletableDeferred<ByteArray>,
  val endpoint: TransportServer<BinaryFrame>,
  val cancelClientParent: () -> Unit,
  val replaceClientWithLegacy: suspend () -> Unit,
  val cancelServerParent: () -> Unit,
  val replaceServerPeer: suspend () -> Unit,
  val forgetServerPairing: () -> Unit,
)

internal suspend fun CoroutineScope.withUpgradePeers(
  clientDriver: LoopbackUpgradeDriver = LoopbackUpgradeDriver(),
  serverDriver: LoopbackUpgradeDriver = LoopbackUpgradeDriver(),
  grace: Long = 45_000L,
  clock: () -> Long = { System.nanoTime() / 1_000_000L },
  wallClock: () -> Long = System::currentTimeMillis,
  publicTcp: Boolean = false,
  oldTcp: Boolean = false,
  serverRecordBytes: Int? = null,
  slow: suspend () -> Unit = {},
  beforeOldSend: suspend (Boolean, ByteArray) -> Unit = { _, _ -> },
  afterOldSend: suspend (Boolean, ByteArray) -> Unit = { _, _ -> },
  dropOldSend: (Boolean, ByteArray) -> Boolean = { _, _ -> false },
  onServerSessionChanged: (List<String>) -> Unit = {},
  block: suspend (UpgradeTestPeers) -> Unit,
) {
  withTimeout(20_000) {
    val codec = DefaultBinaryWireCodec
    val key = ByteArray(32) { 7 }
    val clientNotice = CompletableDeferred<ByteArray>()
    val serverNotice = CompletableDeferred<ByteArray>()
    val config = TransportConfig()
    val serverRuntime = TransportRuntime(config, "upgrade-test", "binary", UpgradeOptions(grace))
    serverRuntime.installTcpDriver(serverDriver, clock, wallClock)
    val clientRuntime = TransportRuntime(config, "upgrade-test", "binary", UpgradeOptions(grace))
    clientRuntime.installTcpDriver(clientDriver, clock, wallClock)
    val host = object : TransportHost<BinaryFrame> {
      override val deviceId = "server"
      override val commands = registry(serverNotice, slow)
      override fun capabilities() = TransportCapabilities(maxStreams = 8)
      override fun pairings() = PairingKeyStore { PairingKey("client", key) }
      override fun onSessionChanged(peerDeviceId: String, links: List<String>) = onServerSessionChanged(links)
    }
    val parent = kotlinx.coroutines.SupervisorJob(coroutineContext[kotlinx.coroutines.Job])
    val serverParent = kotlinx.coroutines.SupervisorJob(coroutineContext[kotlinx.coroutines.Job])
    val client = clientRuntime.newClient(
      CoroutineScope(coroutineContext + parent), codec, "client", "C", registry(clientNotice, slow), enablePipes = true,
    )
    val (clientWire, serverWire) = if (oldTcp) oldTcpLinks() else FakeLink.duplex()
    val left = oldLink(clientWire, true, beforeOldSend, afterOldSend, dropOldSend)
    val right = oldLink(serverWire, false, beforeOldSend, afterOldSend, dropOldSend, serverRecordBytes)
    try {
      val serverScope = CoroutineScope(coroutineContext + serverParent)
      serverRuntime.newServer(serverScope, codec, host, 0, 0, enablePipes = true).use { server ->
        if (publicTcp) server.start()
        server.accept(right)
        client.handshake(left, PairingKey("server", key)).use { connected ->
          server.connected.first { it["client"]?.isNotEmpty() == true }
          val peer = checkNotNull(server.connectionForUpgrade("client"))
          block(
            UpgradeTestPeers(
              connected.connection, peer, left, clientDriver, serverDriver, clientNotice, serverNotice,
              server, { parent.cancel() }, {
                TransportServer(this, codec, host, tcpPort = 0, discoveryPort = 0).use { legacy ->
                  val (legacyLeft, legacyRight) = FakeLink.duplex()
                  legacy.accept(legacyRight)
                  client.handshake(legacyLeft, PairingKey("server", key)).use { next ->
                    assertFalse(next.connection.session.sessionId == connected.connection.session.sessionId)
                    assertEquals(1, ping(next.connection))
                  }
                }
              }, { serverParent.cancel() }, {
                val (replacement, accepting) = FakeLink.duplex()
                server.accept(accepting)
                val legacy = TransportClient(this, codec, "client", "Replacement")
                legacy.handshake(replacement, PairingKey("server", key)).use { next ->
                  assertEquals(0, next.handshake.serverHello.minor)
                  withTimeout(5000) { peer.awaitClosed() }
                  assertEquals(1, ping(next.connection))
                }
              },
            ) { server.revokeUpgrade("client") },
          )
        }
      }
    } finally {
      parent.cancel()
      serverParent.cancel()
    }
  }
  assertEquals(0, clientDriver.openLeases.get())
  assertEquals(0, serverDriver.openLeases.get())
}

private suspend fun oldTcpLinks(): Pair<RecordLink, RecordLink> = withContext(Dispatchers.IO) {
  ServerSocket(0, 1, testLoopbackIp).use { listener ->
    listener.soTimeout = 5000
    val client = Socket(testLoopbackIp, listener.localPort)
    try {
      val server = listener.accept()
      TcpRecordLink.configure(client)
      TcpRecordLink.configure(server)
      TcpRecordLink(client, "lan") to TcpRecordLink(server, "lan")
    } catch (error: Throwable) {
      client.close()
      throw error
    }
  }
}

private fun oldLink(
  link: RecordLink,
  client: Boolean,
  before: suspend (Boolean, ByteArray) -> Unit,
  after: suspend (Boolean, ByteArray) -> Unit,
  drop: (Boolean, ByteArray) -> Boolean,
  recordBytes: Int? = null,
): RecordLink = object : RecordLink by link {
  override val label = PeerConnection.LABEL_LAN
  override val maxRecordBytes = recordBytes ?: link.maxRecordBytes
  override suspend fun send(record: ByteArray) {
    before(client, record)
    if (!drop(client, record)) link.send(record)
    after(client, record)
  }
}

internal fun PeerConnection<BinaryFrame>.tcpUpgrade(): TcpUpgradeCoordinator<BinaryFrame> =
  checkNotNull(upgradeCoordinator)

internal suspend fun awaitUpgrade(predicate: () -> Boolean) {
  withTimeout(5000) { while (!predicate()) yield() }
}

private fun registry(notified: CompletableDeferred<ByteArray>, slow: suspend () -> Unit) =
  CommandRegistry<BinaryFrame>().apply {
    val command = unaryCommand(
      TEST_SLOW, { _: Unit -> BinaryFrame(TEST_SLOW) }, {},
      { _: Unit -> BinaryFrame(TEST_SLOW + 1) }, {},
    )
    register(command) { _, _ -> slow() }
    subscribe(object : Notification<BinaryFrame, ByteArray> {
      override val tag = TEST_NOTICE
      override fun encode(value: ByteArray) = BinaryFrame(tag, value)
      override fun decode(frame: BinaryFrame) = frame.payload
    }) { _, value -> notified.complete(value) }
    handlePipe("echo") { _, pipe ->
      pipe.write(checkNotNull(pipe.read()).reversedArray())
      check(pipe.read() == null)
      pipe.closeWrite()
    }
  }

internal suspend fun ping(peer: PeerConnection<BinaryFrame>): Int =
  peer.open().use {
    assertTrue(DefaultBinaryWireCodec.isPing(it.request(DefaultBinaryWireCodec.pingFrame(1))))
    it.id
  }

internal suspend fun echoPipe(peer: PeerConnection<BinaryFrame>) {
  peer.openPipe("echo").use {
    it.write(byteArrayOf(3, 4, 5))
    it.closeWrite()
    assertArrayEquals(byteArrayOf(5, 4, 3), it.read())
    assertTrue(it.read() == null)
  }
}
