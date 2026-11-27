package com.betterhv.transport.core.session

import com.betterhv.transport.core.wire.HelloData
import com.betterhv.transport.core.wire.TransportCapabilities
import com.betterhv.transport.core.TransportErrorCode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HandshakeValidationTest {
  private val now = 1_700_000_000_000L

  private fun hello(
    timeMs: Long = now,
    deviceId: String = "tablet",
    major: Int = 4,
  ): HelloData.Client = HelloData.Client(major, 0, 0, deviceId, timeMs, TransportCapabilities())

  private fun nonce(value: Int): ByteArray = ByteArray(HandshakeReplayGuard.NONCE_BYTES) { value.toByte() }

  @Test
  fun acceptsFreshHandshakesAndRejectsNonceReplay() {
    val guard = HandshakeReplayGuard()
    assertTrue(guard.check(hello(), nonce(1), now) is HandshakeVerdict.Accept)
    val replay = guard.check(hello(), nonce(1), now)
    assertEquals(TransportErrorCode.ERROR_REPLAY_REJECTED, (replay as HandshakeVerdict.Reject).code)
  }

  @Test
  fun allowsClockRollbackAndSameMillisecondReconnectWithFreshNonce() {
    val guard = HandshakeReplayGuard()
    assertTrue(guard.check(hello(timeMs = now), nonce(1), now) is HandshakeVerdict.Accept)
    // Same millisecond reconnect with a fresh nonce succeeds.
    assertTrue(guard.check(hello(timeMs = now), nonce(2), now) is HandshakeVerdict.Accept)
    // NTP clock rollback within clockSkewMillis with a fresh nonce succeeds.
    assertTrue(guard.check(hello(timeMs = now - 1_000), nonce(3), now) is HandshakeVerdict.Accept)
    // Replaying any seen nonce is still rejected even with a newer timestamp.
    val replayed = guard.check(hello(timeMs = now + 1_000), nonce(1), now)
    assertEquals(TransportErrorCode.ERROR_REPLAY_REJECTED, (replayed as HandshakeVerdict.Reject).code)
  }

  @Test
  fun clockSkewIsRetryableAndCarriesServerTime() {
    val guard = HandshakeReplayGuard()
    val result = guard.check(hello(timeMs = now - 10 * 60_000), nonce(1), now)
    val reject = result as HandshakeVerdict.Reject
    assertEquals(TransportErrorCode.ERROR_CLOCK_SKEW, reject.code)
    assertEquals(now, reject.serverTimeMs)
    assertTrue(reject.retryable)
  }

  @Test
  fun rejectsTheWrongMajorAndMissingIdentity() {
    val guard = HandshakeReplayGuard()
    assertEquals(
      TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL,
      (guard.check(hello(major = 5), nonce(1), now) as HandshakeVerdict.Reject).code,
    )
    assertEquals(
      TransportErrorCode.ERROR_AUTHENTICATION_FAILED,
      (guard.check(hello(deviceId = ""), nonce(2), now) as HandshakeVerdict.Reject).code,
    )
    assertEquals(
      TransportErrorCode.ERROR_AUTHENTICATION_FAILED,
      (guard.check(hello(), ByteArray(4), now) as HandshakeVerdict.Reject).code,
    )
  }

  @Test
  fun negotiatesTheIntersectionOfCapabilities() {
    val local = TransportCapabilities(
      transports = 3, maxStreams = 16, maxRecordBytes = 65536, maxInflightBytes = 4L * 1024 * 1024, features = 9,
    )
    val remote = TransportCapabilities(
      transports = 2, maxStreams = 4, maxRecordBytes = 16384, maxInflightBytes = 2L * 1024 * 1024, features = 24,
    )
    val negotiated = CapabilityNegotiator.negotiate(local, remote)
    assertEquals(2, negotiated.transports)
    assertEquals(4, negotiated.maxStreams)
    assertEquals(16 * 1024, negotiated.maxRecordBytes)
    assertEquals(2L * 1024 * 1024, negotiated.maxInflightBytes)
    assertEquals(8, negotiated.features)
  }

  @Test
  fun defaultsApplyWhenEitherSideOmitsLimits() {
    val negotiated = CapabilityNegotiator.negotiate(
      TransportCapabilities(transports = 1),
      TransportCapabilities(transports = 1),
    )
    assertEquals(CapabilityNegotiator.DEFAULT_MAX_STREAMS, negotiated.maxStreams)
    assertEquals(CapabilityNegotiator.DEFAULT_MAX_RECORD_BYTES, negotiated.maxRecordBytes)
    assertEquals(CapabilityNegotiator.DEFAULT_MAX_INFLIGHT_BYTES, negotiated.maxInflightBytes)
  }

  @Test
  fun minorSelectionIsBoundedByBothSides() {
    assertEquals(0, CapabilityNegotiator.chooseMinor(0, 0, 0))
    assertEquals(2, CapabilityNegotiator.chooseMinor(1, 3, 2))
    assertEquals(3, CapabilityNegotiator.chooseMinor(1, 3, 9))
    assertNull(CapabilityNegotiator.chooseMinor(2, 3, 1))
    assertNull(CapabilityNegotiator.chooseMinor(3, 2, 3))
  }
}
