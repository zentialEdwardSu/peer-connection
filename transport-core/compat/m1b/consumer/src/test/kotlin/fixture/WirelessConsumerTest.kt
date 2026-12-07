package fixture

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.lan.TcpAttach
import com.betterhv.transport.core.session.CommandRegistry
import com.betterhv.transport.core.session.PairingKey
import com.betterhv.transport.core.session.PairingKeyStore
import com.betterhv.transport.core.session.ConnectedPeer
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.session.RecordLink
import com.betterhv.transport.core.session.TransportHost
import com.betterhv.transport.core.spi.WirelessAttempt
import com.betterhv.transport.core.spi.WirelessBinding
import com.betterhv.transport.core.spi.WirelessDriver
import com.betterhv.transport.core.spi.WirelessImpact
import com.betterhv.transport.core.spi.bleControlLink
import com.betterhv.transport.core.spi.registerWireless
import com.betterhv.transport.core.spi.requestWireless
import com.betterhv.transport.core.spi.wirelessPeer
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.wire.TransportEndpoint
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.FilterInputStream
import java.io.IOException
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class WirelessConsumerTest {
  @Before
  fun worker() = println("Upgrade test JVM PID ${ProcessHandle.current().pid()}")

  @Test
  fun publicDriverOwnsTheSocketsUsedForBoundAttach() = runBlocking {
    val client = BoundDriver(4)
    val server = BoundDriver(2)
    val local = runtime()
    val remote = runtime()
    local.registerWireless(client).use {
      remote.registerWireless(server).use {
        val key = ByteArray(32) { 41 }
        val transportClient = local.newClient(this, DefaultBinaryWireCodec, "C", "client")
        remote.newServer(this, DefaultBinaryWireCodec, host(key), tcpPort = 0).use { endpoint ->
          endpoint.start()
          val socket = TcpAttach.dialControl(loopback.hostAddress, endpoint.boundTcpPort)
          transportClient.handshake(socket, PairingKey("S", key)).use { connected ->
            withTimeout(5000) { endpoint.connected.first { it["C"]?.isNotEmpty() == true } }
            val denied = runCatching { remote.requestWireless(connected.connection, 2, false, 1) }.exceptionOrNull()
            assertEquals(TransportErrorCode.ERROR_CONNECTION_REFUSED, (denied as TransportException).code)
            withTimeout(8000) { local.requestWireless(connected.connection, 2, false, 3) }
            val listen = server.prepared.await()
            val dial = client.prepared.await()
            assertTrue(listen.listen)
            assertTrue(dial.initiator)
            assertTrue(!listen.initiator)
            assertEquals(3, dial.localDriver)
            assertEquals(dial.upgradeId, listen.upgradeId)
            assertEquals(dial.sessionId, listen.sessionId)
            assertEquals(1L, dial.generation)
            assertTrue(client.prepareRemaining.get() in 1..45_000)
            assertTrue(server.prepareRemaining.get() in 1..30_000)
            assertEquals(server.boundPort.get(), client.connectedPort.get())
            assertEquals(1, server.accepts.get())
            assertTrue(client.received.get() >= 16)
            connected.connection.open().use { exchange ->
              val codec = DefaultBinaryWireCodec
              assertTrue(codec.isPing(exchange.request(codec.pingFrame(1))))
            }
            server.loseLease()
            withTimeout(5000) { connected.connection.awaitClosed() }
          }
        }
      }
    }
    assertEquals(1, client.released.get())
    assertEquals(1, server.released.get())
  }

  @Test
  fun aClosedHandleCannotRevokeItsSuccessor() {
    val runtime = runtime()
    val first = runtime.registerWireless(BoundDriver(2))
    first.close()
    runtime.registerWireless(BoundDriver(2)).use {
      first.close()
      val result = runCatching { runtime.registerWireless(BoundDriver(2)) }.exceptionOrNull()
      assertEquals(TransportErrorCode.ERROR_BUSY, (result as TransportException).code)
    }
  }

  @Test
  fun publishedServerPeerCanProposeModeThreeAndCannotRetargetAfterReplacement() = runBlocking {
    val listener = BoundDriver(2)
    val dialer = BoundDriver(4)
    val clientRuntime = runtime()
    val serverRuntime = runtime()
    val key = ByteArray(32) { 41 }
    val codec = DefaultBinaryWireCodec
    clientRuntime.registerWireless(listener).use {
      serverRuntime.registerWireless(dialer).use {
        val client = clientRuntime.newClient(this, codec, "C", "client")
        serverRuntime.newServer(this, codec, host(key), tcpPort = 0).use { server ->
          server.start()
          suspend fun connect() = client.handshake(
            TcpAttach.dialControl(loopback.hostAddress, server.boundTcpPort), PairingKey("S", key),
          )
          connect().use {
            withTimeout(5000) { server.connected.first { it["C"]?.isNotEmpty() == true } }
            val stale = checkNotNull(server.wirelessPeer("C"))
            connect().use { current ->
              val live = withTimeout(5000) {
                var published = server.wirelessPeer("C")
                while (published == null || published === stale) {
                  yield()
                  published = server.wirelessPeer("C")
                }
                published
              }
              val obsolete = runCatching { serverRuntime.requestWireless(stale, 2, false, 3) }.exceptionOrNull()
              val foreign = runCatching { clientRuntime.requestWireless(live, 2, false, 3) }.exceptionOrNull()
              for (error in listOf(obsolete, foreign)) {
                assertEquals(TransportErrorCode.ERROR_CONNECTION_REFUSED, (error as TransportException).code)
              }
              for (driver in listOf(listener, dialer)) {
                assertEquals(0, driver.preflights.get())
                assertEquals(0, driver.changes.get())
                assertEquals(0, driver.socketFactories.get() + driver.listenerFactories.get())
              }
              withTimeout(5000) { serverRuntime.requestWireless(live, 2, false, 3) }
              assertSame(live, server.wirelessPeer("C"))
              val dial = dialer.prepared.await()
              val listen = listener.prepared.await()
              assertTrue(!dial.initiator && listen.initiator)
              assertEquals(3, dial.localDriver)
              assertEquals(2, dial.wireMode)
              assertEquals(dial.sessionId, listen.sessionId)
              assertEquals(dial.sessionId, live.session.sessionId)
              assertEquals(dial.sessionId, current.connection.session.sessionId)
              assertEquals(listen.upgradeId, dial.upgradeId)
              assertEquals(listener.boundPort.get(), dialer.connectedPort.get())
              assertEquals(1, listener.accepts.get())
              withTimeout(5000) {
                live.links.first { it == listOf("p2p") }
                current.connection.links.first { it == listOf("p2p") }
              }
              ping(live)
              ping(current.connection)
            }
          }
        }
      }
    }
  }

  @Test
  fun onlyVerifiedIndependentBleAllowsInterruptingListenerPreparation() = runBlocking {
    for (carrier in Carrier.entries) {
      val dialer = BoundDriver(4)
      val listener = BoundDriver(2).also { it.interrupts = true }
      withPeers(dialer, listener, carrier) { local, peer, _ ->
        val result = runCatching { local.requestWireless(peer.connection, 2, false, 1) }
        if (carrier == Carrier.TrustedBle) {
          result.getOrThrow()
          assertEquals(1, listener.changes.get())
          assertEquals(1, dialer.connects.get())
        } else {
          assertEquals(TransportErrorCode.ERROR_UNSUPPORTED_MODE, (result.exceptionOrNull() as TransportException).code)
          assertEquals(0, listener.changes.get())
          assertEquals(0, dialer.connects.get())
        }
        ping(peer)
      }
    }
  }

  @Test
  fun losingBleOrAuthorizationBeforeTheOperationLeavesLanUsable() = runBlocking {
    for (fault in PreparationFault.entries) {
      val entered = CompletableDeferred<Unit>()
      val resume = CompletableDeferred<Unit>()
      val listener = BoundDriver(2).also { driver ->
        driver.interrupts = true
        if (fault == PreparationFault.LostAfterAuthorization) {
          driver.afterAuthorize = {
            withContext(NonCancellable) {
              entered.complete(Unit)
              resume.await()
            }
          }
        } else {
          driver.beforeAuthorize = {
            entered.complete(Unit)
            resume.await()
          }
        }
      }
      val dialer = BoundDriver(4)
      withPeers(dialer, listener, Carrier.TrustedBle, fallbackLan = true) { local, peer, link ->
        val result = async { runCatching { local.requestWireless(peer.connection, 2, false, 1) } }
        entered.await()
        when (fault) {
          PreparationFault.AuthorizationRevoked -> listener.authorized.set(false)
          PreparationFault.LostBeforeAuthorization, PreparationFault.LostAfterAuthorization -> {
            link.close()
            peer.connection.links.first { it == listOf("lan") }
            assertTrue(result.await().isFailure)
          }
        }
        resume.complete(Unit)
        assertTrue(result.await().isFailure)
        val started = fault == PreparationFault.LostAfterAuthorization
        while (started && listener.released.get() == 0) yield()
        assertEquals(if (started) 1 else 0, listener.changes.get())
        assertEquals(if (started) 1 else 0, listener.released.get())
        assertEquals(0, listener.boundPort.get())
        assertEquals(0, dialer.connects.get())
        ping(peer)
      }
    }
  }

  @Test
  fun replayedLossDeniesTheFactoryOnEitherSide() = runBlocking {
    exercisePrelostLease(delayNotification = false)
  }

  @Test
  fun prelostLeaseDeniesBothFactoriesBeforeDelayedNotification() = runBlocking {
    exercisePrelostLease(delayNotification = true)
  }

  private suspend fun CoroutineScope.exercisePrelostLease(delayNotification: Boolean) {
    for (lostListener in listOf(false, true)) {
      val dialer = BoundDriver(4)
      val listener = BoundDriver(2)
      val lost = if (lostListener) listener else dialer
      val waitingToNotify = CompletableDeferred<Unit>()
      val allowNotification = CompletableDeferred<Unit>()
      val notificationDelivered = AtomicBoolean()
      if (delayNotification) {
        lost.beforeLossNotification = {
          waitingToNotify.complete(Unit)
          allowNotification.await()
          notificationDelivered.set(true)
        }
      }
      lost.loseLease()
      val ready = ReadyCounter()
      withPeers(dialer, listener, Carrier.Tcp, onServerRecord = ready::onRecord) { local, peer, _ ->
        ready.keys.set(peer.handshake.keys)
        val request = async { runCatching { local.requestWireless(peer.connection, 2, false, 1) } }
        try {
          if (delayNotification) waitingToNotify.await()
          val error = withTimeout(5000) { request.await() }.exceptionOrNull()
          assertEquals(0, lost.listenerFactories.get() + lost.socketFactories.get())
          assertEquals(TransportErrorCode.ERROR_CONNECTION_REFUSED, (error as TransportException).code)
          while (lost.released.get() == 0) yield()
          assertEquals(1, lost.released.get())
          assertEquals(0, dialer.socketFactories.get())
          assertEquals(if (lostListener) 0 else 1, listener.listenerFactories.get())
          assertEquals(0, listener.accepts.get())
          assertEquals(0, dialer.connects.get())
          if (lostListener) {
            assertEquals(0, listener.boundPort.get())
            assertEquals(0, listener.acceptCalls.get())
          }
          assertEquals(if (lostListener) 0 else 1, ready.count.get())
          assertTrue(!notificationDelivered.get())
          ping(peer)
        } finally {
          allowNotification.complete(Unit)
        }
      }
      assertEquals(1, listener.released.get())
      assertEquals(if (lostListener) 0 else 1, dialer.released.get())
    }
  }

  @Test
  fun lossAfterFactoryAdmissionClosesTheReturnedResourceExactlyOnce() = runBlocking {
    for (lostListener in listOf(true, false)) {
      val entered = CompletableDeferred<Unit>()
      val resume = CountDownLatch(1)
      val dialer = BoundDriver(4)
      val listener = BoundDriver(2)
      val lost = if (lostListener) listener else dialer
      lost.beforeFactoryReturns = {
        entered.complete(Unit)
        check(resume.await(5, TimeUnit.SECONDS))
      }
      val ready = ReadyCounter()
      withPeers(dialer, listener, Carrier.Tcp, onServerRecord = ready::onRecord) { local, peer, _ ->
        ready.keys.set(peer.handshake.keys)
        val request = async { runCatching { local.requestWireless(peer.connection, 2, false, 1) } }
        try {
          entered.await()
          if (lostListener) assertTrue(listener.boundPort.get() > 0)
          lost.loseLease()
          assertTrue(request.await().isFailure)
          while (lost.released.get() == 0) yield()
        } finally {
          resume.countDown()
        }
        val closed = if (lostListener) listener.closedListeners else dialer.closedSockets
        while (closed.get() == 0) yield()
        assertEquals(1, closed.get())
        assertEquals(1, lost.released.get())
        assertEquals(0, dialer.connects.get())
        assertEquals(0, listener.accepts.get())
        assertEquals(if (lostListener) 0 else 1, ready.count.get())
        ping(peer)
      }
      assertEquals(1, listener.closedListeners.get())
      assertEquals(1, listener.released.get())
      assertEquals(if (lostListener) 0 else 1, dialer.closedSockets.get())
      assertEquals(if (lostListener) 0 else 1, dialer.released.get())
    }
  }

  @Test
  fun missingCredentialsCannotPublishReady() = runBlocking {
    val dialer = BoundDriver(4)
    val listener = BoundDriver(2).also { it.missingCredentials = true }
    withPeers(dialer, listener, Carrier.Tcp) { local, peer, _ ->
      assertTrue(runCatching { local.requestWireless(peer.connection, 2, false, 1) }.isFailure)
      assertEquals(0, listener.listenerFactories.get())
      assertEquals(0, dialer.socketFactories.get())
      ping(peer)
    }
    assertEquals(1, listener.released.get())
    assertEquals(0, dialer.released.get())
  }

  @Test
  fun linkLocalDialUsesTheLeaseInterfaceIndexAtConnect() = runBlocking {
    for ((index, explicit) in listOf(17 to true, 39 to false)) {
      val listener = BoundDriver(2).also { it.advertisedAddress = linkLocal(2, 0) }
      val dialer = BoundDriver(4).also {
        it.address = linkLocal(1, if (explicit) 0 else index)
        it.interfaceIndex = if (explicit) index else null
        it.observeScopedConnect = true
      }
      withPeers(dialer, listener, Carrier.Tcp) { local, peer, _ ->
        val result = runCatching { local.requestWireless(peer.connection, 2, false, 1) }
        assertTrue(result.isFailure)
        val target = checkNotNull(dialer.connectTarget.get())
        assertArrayEquals(linkLocal(2, 0).address, target.address.address)
        assertEquals(index, (target.address as Inet6Address).scopeId)
        assertEquals(index, (dialer.boundAddress.get() as Inet6Address).scopeId)
        assertEquals(listener.boundPort.get(), target.port)
        assertEquals(1, dialer.connects.get())
        ping(peer)
      }
    }
  }

  @Test
  fun missingOrConflictingLinkLocalScopeFailsBeforeCallingTheSocketFactory() = runBlocking {
    for ((scope, index) in listOf(0 to 0, 17 to 39)) {
      val listener = BoundDriver(2).also { it.advertisedAddress = linkLocal(2, 0) }
      val dialer = BoundDriver(4).also {
        it.address = linkLocal(1, scope)
        it.interfaceIndex = index
        it.observeScopedConnect = true
      }
      withPeers(dialer, listener, Carrier.Tcp) { local, peer, _ ->
        val error = runCatching { local.requestWireless(peer.connection, 2, false, 1) }.exceptionOrNull()
        assertEquals(TransportErrorCode.ERROR_INVALID_ENDPOINT, (error as TransportException).code)
        assertEquals(0, dialer.socketFactories.get())
        assertEquals(0, dialer.connects.get())
        ping(peer)
      }
      assertEquals(1, dialer.released.get())
    }
  }

  private suspend fun CoroutineScope.withPeers(
    dialer: BoundDriver,
    listener: BoundDriver,
    carrier: Carrier,
    fallbackLan: Boolean = false,
    onServerRecord: ((ByteArray) -> Unit)? = null,
    exercise: suspend CoroutineScope.(TransportRuntime, ConnectedPeer<BinaryFrame>, RecordLink) -> Unit,
  ) = withTimeout(10_000) {
    val local = runtime()
    val remote = runtime()
    val key = ByteArray(32) { 41 }
    val transportClient = local.newClient(this, DefaultBinaryWireCodec, "C", "client")
    local.registerWireless(dialer).use {
      remote.registerWireless(listener).use {
        remote.newServer(this, DefaultBinaryWireCodec, host(key), tcpPort = 0).use { endpoint ->
          endpoint.start()
          val link = if (carrier == Carrier.Tcp) {
            TcpAttach.dialControl(loopback.hostAddress, endpoint.boundTcpPort)
          } else {
            val left = Channel<ByteArray>(16)
            val right = Channel<ByteArray>(16)
            val remoteLink = MemoryLink(left, right)
            endpoint.accept(if (carrier == Carrier.TrustedBle) bleControlLink(remoteLink) else remoteLink)
            val localLink = MemoryLink(right, left)
            if (carrier == Carrier.TrustedBle) bleControlLink(localLink) else localLink
          }
          val observed = if (onServerRecord == null) link else object : RecordLink by link {
            override suspend fun receive(): ByteArray? = link.receive()?.also(onServerRecord)
          }
          transportClient.handshake(observed, PairingKey("S", key)).use { peer ->
            endpoint.connected.first { it["C"]?.isNotEmpty() == true }
            if (fallbackLan) {
              val lan = TransportEndpoint(loopback.hostAddress, endpoint.boundTcpPort)
              transportClient.attachTcp(peer, key, listOf(lan)).single().getOrThrow()
              endpoint.connected.first { it["C"]?.size == 2 }
            }
            exercise(local, peer, link)
          }
        }
      }
    }
  }

  private suspend fun ping(peer: ConnectedPeer<BinaryFrame>) = ping(peer.connection)

  private suspend fun ping(peer: PeerConnection<BinaryFrame>) {
    val codec = DefaultBinaryWireCodec
    peer.open().use { assertTrue(codec.isPing(it.request(codec.pingFrame(1)))) }
  }

  private class ReadyCounter {
    val keys = AtomicReference<SessionKeys>()
    val count = AtomicInteger()

    fun onRecord(record: ByteArray) {
      val key = keys.get()?.directionKey(Direction.S2C) ?: return
      if (RecordCodec.parse(record).header.flags and RecordCodec.FLAG_UPGRADE == 0) return
      val bytes = RecordCodec.open(key, listOf(record))
      if (bytes[1] == 4.toByte()) count.incrementAndGet()
    }
  }

  private enum class Carrier { Tcp, TrustedBle, UntrustedBleName }
  private enum class PreparationFault { LostBeforeAuthorization, AuthorizationRevoked, LostAfterAuthorization }

  private class MemoryLink(
    private val inbound: Channel<ByteArray>,
    private val outbound: Channel<ByteArray>,
  ) : RecordLink {
    override val label = "ble"
    override val maxRecordBytes = 4096
    override suspend fun send(record: ByteArray) = outbound.send(record)
    override suspend fun receive(): ByteArray? = inbound.receiveCatching().getOrNull()
    override fun close() {
      inbound.close()
      outbound.close()
    }
  }

  private fun runtime() = TransportRuntime(TransportConfig(), "spi-fixture", "binary")

  private fun host(key: ByteArray) = object : TransportHost<BinaryFrame> {
    override val deviceId = "S"
    override val commands = CommandRegistry<BinaryFrame>()
    override fun capabilities() = TransportCapabilities(maxStreams = 4)
    override fun pairings() = PairingKeyStore { PairingKey("C", key) }
  }

  private class BoundDriver(override val modes: Int) : WirelessDriver {
    val prepared = CompletableDeferred<WirelessAttempt>()
    val boundPort = AtomicInteger()
    val connectedPort = AtomicInteger()
    val accepts = AtomicInteger()
    val acceptCalls = AtomicInteger()
    val received = AtomicInteger()
    val released = AtomicInteger()
    private val loss = MutableSharedFlow<Unit>(replay = 1)
    private val leaseLost = AtomicBoolean()
    val connects = AtomicInteger()
    val prepareRemaining = AtomicLong()
    val changes = AtomicInteger()
    val preflights = AtomicInteger()
    val listenerFactories = AtomicInteger()
    val socketFactories = AtomicInteger()
    val closedListeners = AtomicInteger()
    val closedSockets = AtomicInteger()
    val connectTarget = AtomicReference<InetSocketAddress>()
    val boundAddress = AtomicReference<InetAddress>()
    val authorized = AtomicBoolean(true)
    var interrupts = false
    var missingCredentials = false
    var address = loopback
    var advertisedAddress: InetAddress? = null
    var interfaceIndex: Int? = null
    var observeScopedConnect = false
    var beforeFactoryReturns: () -> Unit = {}
    var beforeLossNotification: suspend () -> Unit = {}
    var beforeAuthorize: suspend () -> Unit = {}
    var afterAuthorize: suspend () -> Unit = {}

    override suspend fun preflight(attempt: WirelessAttempt): WirelessImpact {
      preflights.incrementAndGet()
      return WirelessImpact(interrupts, !interrupts, authorized.get(), authorized::get)
    }

    suspend fun loseLease() {
      if (leaseLost.compareAndSet(false, true)) loss.emit(Unit)
    }

    override suspend fun prepare(
      attempt: WirelessAttempt,
      remote: InetAddress?,
      ssid: ByteArray?,
      passphrase: ByteArray?,
    ): WirelessBinding {
      beforeAuthorize()
      attempt.authorizeSideEffect()
      prepareRemaining.set(attempt.remainingMillis)
      changes.incrementAndGet()
      afterAuthorize()
      if (remote != null) {
        if (!observeScopedConnect) assertEquals(loopback, remote)
        assertEquals("test-group", ssid?.decodeToString())
        assertEquals("test-password", passphrase?.decodeToString())
      }
      prepared.complete(attempt)
      return object : WirelessBinding {
        override val localAddress = advertisedAddress ?: address
        override val interfaceIndex get() = this@BoundDriver.interfaceIndex ?: super.interfaceIndex
        override val isLost get() = leaseLost.get()
        override val ssid = if (missingCredentials) null else "test-group".encodeToByteArray()
        override val passphrase = "test-password".encodeToByteArray()
        override val lost = loss.onEach { beforeLossNotification() }

        override fun newBoundSocket(): Socket = boundSocket()

        override fun newBoundListener(): ServerSocket = boundListener()

        override fun close() {
          released.incrementAndGet()
        }
      }
    }

    private fun boundSocket(): Socket {
      socketFactories.incrementAndGet()
      return object : Socket() {
        override fun bind(endpoint: SocketAddress) {
          if (!observeScopedConnect) return super.bind(endpoint)
          boundAddress.set((endpoint as InetSocketAddress).address)
        }

        override fun isBound(): Boolean = boundAddress.get() != null || super.isBound()

        override fun getLocalAddress(): InetAddress = boundAddress.get() ?: super.getLocalAddress()

        override fun connect(endpoint: SocketAddress, timeout: Int) {
          assertTrue(isBound)
          connects.incrementAndGet()
          val target = endpoint as InetSocketAddress
          connectTarget.set(target)
          connectedPort.set(target.port)
          if (observeScopedConnect) throw IOException("Observed scoped connect without host network I/O")
          super.connect(endpoint, timeout)
        }

        override fun getInputStream() = object : FilterInputStream(super.getInputStream()) {
          override fun read(bytes: ByteArray, offset: Int, length: Int): Int =
            super.read(bytes, offset, length).also { if (it > 0) received.addAndGet(it) }
        }

        override fun close() {
          closedSockets.incrementAndGet()
          super.close()
        }
      }.also { beforeFactoryReturns() }
    }

    private fun boundListener(): ServerSocket {
      listenerFactories.incrementAndGet()
      return object : ServerSocket() {
        override fun getInetAddress(): InetAddress = advertisedAddress ?: super.getInetAddress()

        override fun accept(): Socket {
          acceptCalls.incrementAndGet()
          return super.accept().also { accepts.incrementAndGet() }
        }

        override fun close() {
          closedListeners.incrementAndGet()
          super.close()
        }
      }.apply {
        bind(InetSocketAddress(loopback, 0))
        boundPort.set(localPort)
        beforeFactoryReturns()
      }
    }
  }

  private companion object {
    val loopback: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    fun linkLocal(last: Int, scope: Int): Inet6Address =
      Inet6Address.getByAddress(null, ByteArray(16).apply {
        this[0] = 0xfe.toByte()
        this[1] = 0x80.toByte()
        this[15] = last.toByte()
      }, scope)
  }
}
