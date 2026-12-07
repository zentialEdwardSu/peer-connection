package com.betterhv.transport.windows

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.sun.jna.NativeLibrary
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.Socket
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class WfdWireTest {
  @Test
  fun frozenCFramesAndGuid() {
    val query = hex("28000000 0100 0000 0100 0000 00000000 0100000000000000 0100000000000000 0000000000000000")
    assertArrayEquals(query, WfdWire.encode(WfdFrame(WfdKind.QUERY, 1, 1)))
    val caps = hex(
      "2f000000 0100 0000 0180 0000 00000000 0100000000000000 0100000000000000 0000000000000000 0e040003000000",
    )
    assertEquals(3L, WfdWire.decode(caps).number(WfdTag.MODES))
    assertArrayEquals(hex("0123456789abcdeffedc9876543210ba"), WfdWire.guid(adapter))
    assertEquals(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, failure {
      WfdWire.decode(query.copyOf().also { it[0] = 0 })
    })
    assertEquals(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, failure {
      WfdWire.decode(query.copyOf().also { it[8] = 127 })
    })
    assertEquals(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, failure {
      WfdWire.encode(WfdFrame(WfdKind.JOIN_GC, 1, 1, fields = mapOf(
        WfdTag.AEP to hex("eda080"), WfdTag.CONSENT to byteArrayOf(1), WfdTag.REMAINING to WfdWire.integer(1000),
      )))
    })
  }

  @Test
  fun missingWirelessSymbolsLeaveTheLegacyLoaderUsable() {
    assertNull(JnaWfdApi.load("kernel32"))
    val prior = fixture("legacy") ?: return
    NativeLibrary.getInstance(prior).use { legacy ->
      legacy.getFunction("nl_capabilities").invokeInt(emptyArray())
      assertNull(JnaWfdApi.load(prior))
    }
  }

  @Test
  fun jnaResolvesTheBundledVersionedExports() {
    if (System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) {
      assertNotNull(JnaWfdApi.load())
    }
  }

  @Test
  fun jnaAndNativeCReadTheSameGoldenFrames() {
    val path = fixture("abi") ?: return
    val native = checkNotNull(JnaWfdApi.load(path))
    val context = native.open(adapter)
    try {
      val query = hex("28000000 0100 0000 0100 0000 00000000 0100000000000000 0100000000000000 0000000000000000")
      native.submit(context, query)
      val response = checkNotNull(native.poll(context, 1000))
      val caps = hex(
        "2f000000 0100 0000 0180 0000 00000000 0100000000000000 0100000000000000 0000000000000000 0e040003000000",
      )
      assertArrayEquals(caps, response)
      assertEquals(3L, WfdWire.decode(response).number(WfdTag.MODES))
      assertNull(native.poll(context, 1))
    } finally {
      native.close(context)
    }
  }

  @Test
  fun nativeLeaseLostBeforeSubscriptionIsSynchronousAndReleasesOnce() = runBlocking {
    val fake = FakeApi()
    val loopback = InetAddress.getByName("127.0.0.1")
    WindowsWfdSession(fake, adapter) { address, index -> address == loopback && index == 31 }.use { session ->
      withTimeout(5000) {
        for (kind in listOf(WfdKind.JOIN_STA, WfdKind.START_AP, WfdKind.JOIN_GC)) {
          val request = async { session.request(kind, 3, inputs(kind)) }
          val issued = fake.take()
          val address = linkedMapOf(
            WfdTag.GUID to WfdWire.guid(adapter), WfdTag.LUID to WfdWire.integer(7, 8),
            WfdTag.IF_INDEX to WfdWire.integer(31), WfdTag.LOCAL to loopback.address,
          )
          if (kind == WfdKind.START_AP) {
            address[WfdTag.SSID] = "test-group".encodeToByteArray()
            address[WfdTag.PASS] = "test-password".encodeToByteArray()
          }
          if (kind == WfdKind.JOIN_GC) address[WfdTag.REMOTE] = loopback.address
          fake.send(WfdFrame(WfdKind.UP, issued.requestId, 3, issued.requestId, fields = address))
          val lease = checkNotNull(request.await().lease)
          if (kind == WfdKind.START_AP) {
            lease.newBoundListener().use { listener ->
              Socket(loopback, listener.localPort).use { client ->
                listener.accept().use { accepted -> assertEquals(loopback, accepted.localAddress) }
                assertTrue(client.isConnected)
              }
            }
          } else {
            lease.newBoundSocket().use { client ->
              assertTrue(client.isBound)
              assertTrue(!client.isConnected)
              assertEquals(loopback, client.localAddress)
            }
          }
          fake.send(WfdFrame(WfdKind.LOST, issued.requestId, 3, issued.requestId, status = 20))
          while (!lease.isLost) kotlinx.coroutines.yield()
          assertTrue(lease.isLost)
          lease.close()
          lease.close()
          val release = fake.take()
          assertEquals(WfdKind.RELEASE, release.kind)
          assertEquals(issued.requestId, release.leaseId)
          fake.send(WfdFrame(WfdKind.DONE, release.requestId, release.generation, release.leaseId))
        }
      }
    }
    assertEquals(1, fake.closes.get())
  }

  @Test
  fun releaseRemainsOwnedAcrossSynchronousQuotaAndAsynchronousFailure() = runBlocking {
    val fake = FakeApi()
    WindowsWfdSession(fake, adapter) { _, _ -> true }.use { session ->
      withTimeout(5000) {
        val opening = async { session.request(WfdKind.START_AP, 1, inputs(WfdKind.START_AP)) }
        val request = fake.take()
        fake.send(up(request))
        val lease = checkNotNull(opening.await().lease)
        fake.failNextRelease.set(true)
        lease.close()
        lease.close()
        assertEquals(WfdKind.RELEASE, fake.take().kind)
        assertTrue(lease.isLost)

        val recovering = async { runCatching { session.recover(2, 3000) {} } }
        val retry = fake.take()
        assertEquals(WfdKind.RELEASE, retry.kind)
        assertEquals(request.requestId, retry.leaseId)
        fake.send(terminal(retry, WfdKind.FAILED, 6))
        val recovery = fake.take()
        assertEquals(WfdKind.RECOVER, recovery.kind)
        fake.send(terminal(recovery, WfdKind.FAILED, 12))
        assertEquals(TransportErrorCode.ERROR_BUSY, (recovering.await().exceptionOrNull() as TransportException).code)

        val retryRecovery = async { session.recover(3, 3000) {} }
        val finalRelease = fake.take()
        assertEquals(WfdKind.RELEASE, finalRelease.kind)
        assertEquals(request.requestId, finalRelease.leaseId)
        fake.send(terminal(finalRelease, WfdKind.DONE))
        val finalRecovery = fake.take()
        assertEquals(WfdKind.RECOVER, finalRecovery.kind)
        fake.send(terminal(finalRecovery, WfdKind.DONE))
        retryRecovery.await()

        val next = async { session.request(WfdKind.START_AP, 3, inputs(WfdKind.START_AP)) }
        val nextRequest = fake.take()
        fake.send(up(nextRequest))
        assertEquals(nextRequest.requestId, next.await().terminal.leaseId)
      }
    }
  }

  @Test
  fun cancelQuotaIsRetriedAndALateUpIsReleasedBeforeRecovery() = runBlocking {
    val fake = FakeApi()
    WindowsWfdSession(fake, adapter) { _, _ -> true }.use { session ->
      withTimeout(5000) {
        val opening = async { session.request(WfdKind.START_AP, 1, inputs(WfdKind.START_AP)) }
        val request = fake.take()
        fake.failNextCancel.set(true)
        opening.cancelAndJoin()
        val first = fake.take()
        val second = fake.take()
        for (cancel in listOf(first, second)) {
          assertEquals(WfdKind.CANCEL, cancel.kind)
          assertEquals(request.requestId, cancel.number(WfdTag.TARGET))
        }
        val recovery = async { session.recover(2, 3000) {} }
        fake.send(up(request))
        fake.send(terminal(second, WfdKind.DONE))
        val release = fake.take()
        assertEquals(WfdKind.RELEASE, release.kind)
        assertEquals(request.requestId, release.leaseId)
        fake.send(terminal(release, WfdKind.DONE))
        val recover = fake.take()
        assertEquals(WfdKind.RECOVER, recover.kind)
        fake.send(terminal(recover, WfdKind.DONE))
        recovery.await()
      }
    }
  }

  private fun up(request: WfdFrame) = WfdFrame(
    WfdKind.UP, request.requestId, request.generation, request.requestId, fields = mapOf(
      WfdTag.GUID to WfdWire.guid(adapter), WfdTag.LUID to WfdWire.integer(7, 8),
      WfdTag.IF_INDEX to WfdWire.integer(31), WfdTag.LOCAL to byteArrayOf(127, 0, 0, 1),
      WfdTag.SSID to "test-group".encodeToByteArray(), WfdTag.PASS to "test-password".encodeToByteArray(),
    ),
  )

  private fun terminal(request: WfdFrame, kind: WfdKind, status: Int = 0) =
    WfdFrame(kind, request.requestId, request.generation, request.leaseId, status)

  private fun fixture(name: String): String? {
    val path = System.getProperty("peertransport.wfd.$name.fixture")
    if (System.getProperty("peertransport.wfd.fixtures.required") == "true") {
      checkNotNull(path) { "Missing $name DLL fixture" }
    }
    return path
  }

  private fun inputs(kind: WfdKind) = buildMap {
    put(WfdTag.CONSENT, byteArrayOf(1))
    put(WfdTag.REMAINING, WfdWire.integer(2000))
    if (kind == WfdKind.JOIN_STA) {
      put(WfdTag.SSID, byteArrayOf(1))
      put(WfdTag.PASS, "test-password".encodeToByteArray())
    }
    if (kind == WfdKind.JOIN_GC) put(WfdTag.AEP, "test-aep".encodeToByteArray())
  }

  private class FakeApi : WfdApi {
    private val incoming = LinkedBlockingQueue<ByteArray>()
    private val outgoing = LinkedBlockingQueue<WfdFrame>()
    val closes = AtomicInteger()
    val failNextRelease = AtomicBoolean()
    val failNextCancel = AtomicBoolean()

    override fun open(adapter: UUID): Long = 1
    override fun submit(context: Long, frame: ByteArray) {
      val request = WfdWire.decode(frame)
      outgoing.put(request)
      if ((request.kind == WfdKind.RELEASE && failNextRelease.compareAndSet(true, false)) ||
        (request.kind == WfdKind.CANCEL && failNextCancel.compareAndSet(true, false))
      ) wfdFailure(21, "Injected native queue quota")
    }

    override fun poll(context: Long, timeoutMs: Int): ByteArray? =
      incoming.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS)

    override fun close(context: Long) {
      closes.incrementAndGet()
    }

    suspend fun take(): WfdFrame = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
      checkNotNull(outgoing.poll(2, TimeUnit.SECONDS))
    }

    fun send(event: WfdFrame) {
      incoming.put(WfdWire.encode(event))
    }
  }

  private fun hex(text: String) = text.replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()

  private fun failure(block: () -> Any?): TransportErrorCode =
    (runCatching(block).exceptionOrNull() as TransportException).code

  private companion object {
    val adapter = UUID.fromString("01234567-89ab-cdef-fedc-9876543210ba")
  }
}
