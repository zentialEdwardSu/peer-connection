package com.betterhv.transport.android

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.TransportRuntime
import com.betterhv.transport.core.bench.FakeLink
import com.betterhv.transport.core.session.CommandRegistry
import com.betterhv.transport.core.session.PairingKey
import com.betterhv.transport.core.session.PairingKeyStore
import com.betterhv.transport.core.session.TransportHost
import com.betterhv.transport.core.spi.WirelessAttempt
import com.betterhv.transport.core.spi.WirelessBinding
import com.betterhv.transport.core.spi.WirelessDriver
import com.betterhv.transport.core.spi.WirelessImpact
import com.betterhv.transport.core.spi.bleControlLink
import com.betterhv.transport.core.spi.registerWireless
import com.betterhv.transport.core.spi.requestWireless
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.TransportCapabilities
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

class AndroidWirelessUpgradeTest {
  @Test
  fun goAndStationUseTheirLeaseFactoriesInAuthenticatedUpgrade() = runBlocking {
    for (listen in listOf(true, false)) exercise(listen, authorized = true)
  }

  @Test
  fun deniedAndroidConsentLeavesOriginalRpcAndNeverAcquiresLease() = runBlocking {
    for (listen in listOf(true, false)) exercise(listen, authorized = false)
  }

  @Test
  fun permissionRevokedAfterConsentPreventsEitherAndroidOperation() = runBlocking {
    for (listen in listOf(true, false)) exercise(listen, authorized = true, revoke = true)
  }

  @Test
  fun unprovableGoFallbacksDoNotAdvanceThePeerToDial() = runBlocking {
    for (systemOnly in listOf(true, false)) {
      exercise(androidListens = true, authorized = true, fallback = UnprovableGo(systemOnly))
    }
  }

  @Test
  fun sameDriverConfirmsAcknowledgedRemovalBeforeTheNextUpgrade() = runBlocking {
    val retirement = DelayedRemovalGo()
    exercise(androidListens = true, authorized = true, retirement = retirement)
    assertEquals(2, retirement.created)
    assertEquals(1, retirement.recovered)
  }

  private suspend fun CoroutineScope.exercise(
    androidListens: Boolean,
    authorized: Boolean,
    revoke: Boolean = false,
    fallback: UnprovableGo? = null,
    retirement: DelayedRemovalGo? = null,
  ) = withTimeout(12000) {
    val android = TransportRuntime(TransportConfig(), "android-test", "binary")
    val remote = TransportRuntime(TransportConfig(), "android-test", "binary")
    val fake = FakeBackend(this, fallback, retirement)
    val counterpartOpens = AtomicInteger()
    val key = ByteArray(32) { 22 }
    val codec = DefaultBinaryWireCodec
    val androidMode = if (androidListens) 1 else 2
    val driver = AndroidWirelessDriver(fake, {
      if (revoke) fake.permission = false
      authorized
    }, setOf(androidMode))
    val counterpart = object : WirelessDriver {
      override val modes = if (androidListens) 4 else 8
      override suspend fun preflight(attempt: WirelessAttempt) = WirelessImpact(false, true, true)
      override suspend fun prepare(
        attempt: WirelessAttempt, remote: InetAddress?, ssid: ByteArray?, passphrase: ByteArray?,
      ): WirelessBinding {
        attempt.authorizeSideEffect()
        counterpartOpens.incrementAndGet()
        return Lease(!androidListens, {}) {}
      }
    }
    android.registerWireless(driver).use {
      remote.registerWireless(counterpart).use {
        val host = object : TransportHost<BinaryFrame> {
          override val deviceId = "android"
          override val commands = CommandRegistry<BinaryFrame>()
          override fun capabilities() = TransportCapabilities(maxStreams = 4)
          override fun pairings() = PairingKeyStore { PairingKey("remote", key) }
        }
        android.newServer(this, codec, host, tcpPort = 0).use { receiver ->
          repeat(if (retirement == null) 1 else 2) { generation ->
            val (a, b) = FakeLink.duplex()
            receiver.accept(bleControlLink(b))
            remote.newClient(this, codec, "remote", "M2 test peer")
              .handshake(bleControlLink(a), PairingKey("android", key)).use { client ->
                receiver.connected.first { it.containsKey("remote") }
                val mode = if (androidListens) 2 else 3
                val request = runCatching {
                  remote.requestWireless(client.connection, mode, !androidListens, androidMode)
                }
                if (fallback != null) {
                  assertEquals(
                    TransportErrorCode.ERROR_UNSUPPORTED_MODE, (request.exceptionOrNull() as TransportException).code,
                  )
                  fallback.closed.await()
                  assertEquals(if (fallback.systemOnly) 0 else 1, fallback.creates)
                  assertEquals(0, fallback.removes)
                  assertEquals(0, counterpartOpens.get())
                  assertEquals(listOf("ble"), client.connection.links.value)
                } else if (authorized && !revoke) {
                  request.getOrThrow()
                  client.connection.links.first { it == listOf("p2p") }
                  assertEquals(generation + 1, fake.opens.get())
                  if (retirement == null) assertEquals(if (androidListens) "listen" else "bind", fake.usedFactory)
                } else {
                  val code = if (revoke) {
                    TransportErrorCode.ERROR_PENDING_APPROVAL
                  } else {
                    TransportErrorCode.ERROR_CANCELLED
                  }
                  assertEquals(code, (request.exceptionOrNull() as TransportException).code)
                  assertEquals(0, fake.opens.get())
                  assertEquals(null, fake.usedFactory)
                }
                client.connection.open().use { exchange ->
                  assertTrue(codec.isPing(exchange.request(codec.pingFrame(1))))
                }
              }
            if (retirement != null && generation == 0) {
              withTimeout(4500) {
                retirement.originalClosed.await()
                receiver.connected.first { it.isEmpty() }
              }
              assertTrue(retirement.current != null)
            }
          }
        }
      }
    }
  }

  private class UnprovableGo(val systemOnly: Boolean) : GoService {
    var creates = 0
    var removes = 0
    private var reads = 0
    val closed = CompletableDeferred<Unit>()

    override suspend fun group() = if (reads++ == 0) null else
      GoGroup(true, "DIRECT-user", "user-password", "group0", "owner", "Other device")

    override suspend fun create(name: String, passphrase: String) {
      creates++
      throw GoConfigRejected()
    }

    override suspend fun endpoint(group: GoGroup): GoEndpoint = error("Unowned credentials reached endpoint setup")

    override suspend fun remove() {
      removes++
    }

    override fun close() {
      closed.complete(Unit)
    }
  }

  private class DelayedRemovalGo {
    var created = 0
      private set
    var recovered = 0
      private set
    var current: GoGroup? = null
      private set
    val originalClosed = CompletableDeferred<Unit>()

    fun channel(forRecovery: Boolean = false): GoService {
      val initial = !forRecovery && created == 0
      return object : GoService {
        private var removalStarted = false
        private var observedAfterStart = false

        override suspend fun group(): GoGroup? {
          if (!initial && removalStarted) {
            if (observedAfterStart) current = null
            observedAfterStart = true
          }
          return current
        }

        override suspend fun create(name: String, passphrase: String) {
          check(current == null)
          created++
          current = GoGroup(true, name, passphrase, "p2p", "owner", "Android")
        }

        override suspend fun endpoint(group: GoGroup) = GoEndpoint(loopback, 1, group.deviceName)

        override suspend fun remove() {
          removalStarted = true
          if (forRecovery) recovered++
        }

        override fun close() {
          if (initial) originalClosed.complete(Unit)
        }
      }
    }
  }

  private class FakeBackend(
    private val scope: CoroutineScope,
    private val fallback: UnprovableGo?,
    private val retirement: DelayedRemovalGo?,
  ) : AndroidWirelessBackend {
    private val recovery = GoCleanupRecovery()
    val opens = AtomicInteger()
    @Volatile var usedFactory: String? = null
    @Volatile var permission = true

    override fun hasPermission() = permission

    override suspend fun recoverHost(remainingMillis: Long) {
      retirement?.let { recovery.recover(remainingMillis) { it.channel(forRecovery = true) } }
    }

    override suspend fun host(attempt: WirelessAttempt, release: () -> Unit): WirelessBinding {
      retirement?.let {
        val hostScope = CoroutineScope(scope.coroutineContext + SupervisorJob())
        return UpgradeGo(it.channel(), hostScope, ::hasPermission, release, recovery).host(
          "DIRECT-BH-${opens.get()}", "configured-password", false, attempt.remainingMillis,
          attempt::authorizeSideEffect,
        ) { _, _ -> opens.incrementAndGet() }
      }
      fallback?.let {
        return UpgradeGo(it, CoroutineScope(scope.coroutineContext + SupervisorJob()), ::hasPermission, release).host(
          "DIRECT-BH-request", "configured-password", it.systemOnly, attempt.remainingMillis,
          attempt::authorizeSideEffect,
        ) { _, _ -> error("Unowned credentials reached lease publication") }
      }
      attempt.authorizeSideEffect()
      opens.incrementAndGet()
      return Lease(true, release) { usedFactory = it }
    }

    override suspend fun station(
      attempt: WirelessAttempt,
      remote: InetAddress,
      ssid: ByteArray,
      passphrase: ByteArray,
      release: () -> Unit,
    ): WirelessBinding {
      attempt.authorizeSideEffect()
      assertEquals(loopback, remote)
      assertArrayEquals(group, ssid)
      assertArrayEquals(password, passphrase)
      opens.incrementAndGet()
      return Lease(false, release) { usedFactory = it }
    }
  }

  private class Lease(
    listen: Boolean,
    private val release: () -> Unit,
    private val used: (String) -> Unit,
  ) : AndroidWirelessLease({ true }) {
    override val localAddress = loopback
    override val ssid = if (listen) group.copyOf() else null
    override val passphrase = if (listen) password.copyOf() else null

    override fun newBoundListener() = listenBound(loopback).also { used("listen") }
    override fun newBoundSocket() = Socket().apply { bind(InetSocketAddress(loopback, 0)); used("bind") }
    override fun releaseResource() = release()
  }

  private companion object {
    val loopback: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    val group = "test-group".encodeToByteArray()
    val password = "test-password".encodeToByteArray()
  }
}
