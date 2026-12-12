package com.betterhv.peer.android

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class BlePeripheralLifecycleTest {
  @Test
  fun resubscribeRetainsMtuAndAllocatesANewLink() {
    val peers = mutableMapOf<String, PeripheralPeer<String>>()
    assertTrue(peers.acceptPeripheralConnection("peer", "device", capacity = 1))
    val peer = peers.getValue("peer")
    peer.mtu = 247
    peer.subscribe { mtu ->
      assertEquals(247, mtu)
      1L
    }

    assertTrue(peers.acceptPeripheralConnection("peer", "duplicate device", capacity = 1))
    assertFalse(peers.acceptPeripheralConnection("other", "other device", capacity = 1))
    assertSame(peer, peers.getValue("peer"))
    peer.subscribe { error("already subscribed") }
    assertEquals(1L, peer.unsubscribe())
    assertNull(peer.unsubscribe())

    peer.subscribe { mtu ->
      assertEquals(247, mtu)
      2L
    }
    assertEquals(2L, peer.link)
  }

  @Test
  fun physicalReconnectStartsAtDefaultMtu() {
    val peers = mutableMapOf<String, PeripheralPeer<String>>()
    assertTrue(peers.acceptPeripheralConnection("peer", "device", capacity = 1))
    val first = peers.getValue("peer")
    first.mtu = 247
    first.subscribe { 1L }
    assertEquals(1L, peers.remove("peer")?.unsubscribe())

    assertTrue(peers.acceptPeripheralConnection("peer", "reconnected device", capacity = 1))
    val second = peers.getValue("peer")
    assertNotSame(first, second)
    assertNull(second.link)
    second.subscribe { mtu ->
      assertEquals(23, mtu)
      2L
    }
    assertEquals(2L, second.link)
  }

  @Test
  fun connectedCallbackCanReplaceLocallyDisconnectingPeerAtCapacity() {
    val peers = mutableMapOf<String, PeripheralPeer<String>>()
    assertTrue(peers.acceptPeripheralConnection("peer", "device", capacity = 1))
    val first = peers.getValue("peer")
    first.mtu = 247
    first.subscribe { 1L }
    first.startDisconnect()
    assertEquals(1L, first.unsubscribe())
    first.subscribe { error("disconnect is pending") }

    assertTrue(peers.acceptPeripheralConnection("peer", "reconnected device", capacity = 1))
    val second = peers.getValue("peer")
    assertNotSame(first, second)
    assertFalse(second.disconnecting)
    assertEquals("reconnected device", second.device)
    second.subscribe { mtu ->
      assertEquals(23, mtu)
      2L
    }
    assertEquals(2L, second.link)
  }

  @Test
  fun notificationConfirmationBeforeUnsubscribeRemainsSuccessful() = runBlocking {
    val notification = PeripheralNotification(PeripheralPeer("device"))
    notification.complete(0)
    notification.revoke()
    assertEquals(0, withTimeout(1_000) { notification.await() })
    assertTrue(notification.callbackReceived)
  }

  @Test
  fun delayedConfirmationCannotOverrideAnUnsubscribedNotification() = runBlocking {
    val notification = PeripheralNotification(PeripheralPeer("device"))
    notification.revoke()
    assertFalse(notification.callbackReceived)
    notification.complete(0)
    assertNull(withTimeout(1_000) { notification.await() })
    assertTrue(notification.callbackReceived)
  }
}
