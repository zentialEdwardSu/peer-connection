package com.betterhv.peer.android

import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class BleDiagnosticProgressTest {
  @Test
  fun deliversPeripheralReadinessAndSummaryBeforeTerminalFailure() {
    val expected = listOf(
      "advertising=Ready mode=pair rounds=2 startup_ms=1",
      "round=1 mode=pair result=fail negotiated_mtu=517 software_mtu=23",
      "summary completed=1 passed=0 requested=2",
    )
    val received = mutableListOf<String>()
    val failure = IOException("BLE bootstrap round failed")
    val thrown = assertThrows(IOException::class.java) {
      runBlocking {
        val caller = Thread.currentThread()
        runBleDiagnosticProgress(2, "BLE bootstrap", close = {}, onProgress = { line ->
          assertSame(caller, Thread.currentThread())
          received += line
        }) { progress ->
          expected.forEach(progress)
          throw failure
        }
      }
    }
    assertEquals(failure.message, thrown.message)
    assertEquals(expected, received)
  }

  @Test
  fun closesPeripheralWhenItsProgressConsumerFails() {
    val closed = CountDownLatch(1)
    val received = mutableListOf<String>()
    val failure = IllegalStateException("Synthetic consumer failure")
    val thrown = assertThrows(IllegalStateException::class.java) {
      runBlocking {
        runBleDiagnosticProgress(2, "BLE bootstrap", close = closed::countDown, onProgress = { line ->
          received += line
          throw failure
        }) { progress ->
          progress("advertising=Ready")
          assertTrue("Cancellation must wake the native operation", closed.await(2, TimeUnit.SECONDS))
          progress("summary completed=0 passed=0 requested=2")
        }
      }
    }
    assertEquals(failure.message, thrown.message)
    assertEquals(0L, closed.count)
    assertEquals(listOf("advertising=Ready"), received)
  }
}
