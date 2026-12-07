package com.betterhv.transport.android

import com.betterhv.transport.core.p2p.P2pDataPlane
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.TransportErrorCode
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicBoolean

class AndroidWirelessSocketsTest {
  @Test
  fun lossBeforeObservationIsMonotonicAndCloseReleasesOnce() = runBlocking {
    val releases = AtomicInteger()
    val lease = object : AndroidWirelessLease({ true }) {
      override val localAddress = loopback
      override val ssid: ByteArray? get() = null
      override val passphrase: ByteArray? get() = null
      override fun newBoundSocket() = Socket()
      override fun newBoundListener() = ServerSocket()
      override fun releaseResource() {
        releases.incrementAndGet()
      }
    }
    assertFalse(lease.isLost)
    lease.invalidate()
    assertTrue(lease.isLost)
    withTimeout(1000) { lease.lost.first() }
    lease.close()
    lease.close()
    assertTrue(lease.isLost)
    assertEquals(1, releases.get())
  }

  @Test
  fun selectedSocketIsBoundBeforeConnectingAndCarriesTheData() {
    listenBound(loopback).use { server ->
      val order = mutableListOf<String>()
      val address = InetSocketAddress(loopback, server.localPort)
      P2pDataPlane.connectBound(address, 1000) {
        object : Socket() {
          override fun bind(bindpoint: SocketAddress) {
            order += "bind"
            super.bind(bindpoint)
          }

          override fun connect(endpoint: SocketAddress, timeout: Int) {
            assertTrue(isBound)
            order += "connect"
            super.connect(endpoint, timeout)
          }
        }.apply { bind(InetSocketAddress(loopback, 0)) }
      }.use { client ->
        server.accept().use { accepted ->
          client.getOutputStream().write(37)
          assertEquals(37, accepted.getInputStream().read())
        }
      }
      assertEquals(listOf("bind", "connect"), order)
    }
  }

  @Test
  fun routeRequiresAddressInSelectedNetworksPrefix() {
    val local = InetAddress.getByName("10.213.52.19")
    assertTrue(samePrefix(local, InetAddress.getByName("10.213.55.2"), 22))
    assertFalse(samePrefix(local, InetAddress.getByName("10.213.56.2"), 22))
    assertFalse(samePrefix(local, InetAddress.getByName("::1"), 22))
    assertFalse(samePrefix(local, InetAddress.getByName("10.213.56.2"), 0))
  }

  @Test
  fun onlySelectedNetworkCanPublishAnAddressAndLateCallbacksCannotReviveIt() = runBlocking {
    val ended = AtomicBoolean()
    val losses = AtomicInteger()
    val state = StationSelection<String>(ended::get) {
      if (ended.compareAndSet(false, true)) losses.incrementAndGet()
    }
    val selectedAddress = InetAddress.getByName("10.213.52.19")
    val overlapAddress = InetAddress.getByName("10.213.52.20")
    state.select("selected")
    state.select("other")
    state.update("other", overlapAddress, 17)
    state.update("selected", null, 11)
    assertEquals(null, state.bound)
    state.update("selected", selectedAddress, 11)
    assertEquals(selectedAddress, withTimeout(1000) { state.awaitAddress() })
    state.lost("other")
    assertFalse(ended.get())
    state.lost("selected")
    state.unavailable()
    state.update("selected", overlapAddress, 17)
    assertEquals(1, losses.get())
    assertEquals(selectedAddress, state.bound?.address)
  }

  @Test
  fun unavailableCompletesWithPermissionErrorBeforeAddressPublication() = runBlocking {
    val ended = AtomicBoolean()
    val state = StationSelection<String>(ended::get) { ended.set(true) }
    state.unavailable()
    val error = runCatching { state.awaitAddress() }.exceptionOrNull() as TransportException
    assertEquals(TransportErrorCode.ERROR_PENDING_APPROVAL, error.code)
    state.select("late")
    state.update("late", loopback, 1)
    assertEquals(null, state.bound)
  }

  private companion object {
    val loopback: InetAddress = InetAddress.getByName("127.0.0.1")
  }
}
