package com.betterhv.transport.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.UUID

class TransferCoreTest {
  @Test fun `pairing derives the same secret and verification code`() {
    val a = TransportCrypto.generatePairingKeyPair()
    val b = TransportCrypto.generatePairingKeyPair()
    val ab = TransportCrypto.sharedSecret(a, b.public.encoded)
    val ba = TransportCrypto.sharedSecret(b, a.public.encoded)
    assertArrayEquals(ab, ba)
    assertEquals(
      TransportCrypto.verificationCode(ab, "pair".encodeToByteArray()),
      TransportCrypto.verificationCode(ba, "pair".encodeToByteArray()),
    )
  }

  @Test fun `ssid normalization and fingerprint are stable`() {
    val key = ByteArray(32) { it.toByte() }
    assertArrayEquals(
      TransferNetworkSecurity.ssidFingerprint(key, "\"Cafe WiFi\""),
      TransferNetworkSecurity.ssidFingerprint(key, "Cafe WiFi"),
    )
    assertNull(TransferNetworkSecurity.ssidFingerprint(key, "<unknown ssid>"))
  }

  @Test fun `endpoint and capability validation reject unsafe values`() {
    org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { NetworkEndpoint("0.0.0.0").validated() }
    org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { NetworkEndpoint("224.0.0.1").validated() }
    org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { NetworkEndpoint("192.168.1.255").validated() }
    org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { TransferModes.requireValid(4) }
    org.junit.Assert.assertThrows(IllegalArgumentException::class.java) { NetworkEndpoint("192.168.1.2", 0) }
  }

  @Test fun `progress meter reports speed average and eta`() {
    var now = 1_000L
    val meter = TransferProgressMeter(now) { now }
    now += 1_000L
    val sample = meter.sample(2_000L, 10_000L)
    assertEquals(2_000L, sample.bytesPerSecond)
    assertEquals(2_000L, sample.averageBytesPerSecond)
    assertEquals(4_000L, sample.etaMillis)
  }

  @Test fun `event log is structured bounded and replayable`() {
    var now = 10L
    val log = TransferEventLog(capacity = 2) { now++ }
    val id = UUID.randomUUID()
    log.record(TransferEvent.PhaseChanged(id, TransferPhase.IDLE, TransferPhase.DISCOVERING))
    log.record(TransferEvent.CapabilityNegotiated(TransferModes.ALL, TransferModes.LAN, SsidMatch.MATCH))
    log.record(TransferEvent.TransportSelected(id, TransferMode.LAN, NetworkEndpoint("192.168.1.8")))

    assertEquals(2, log.entries.value.size)
    assertEquals("capabilities", log.entries.value.first().category)
    assertEquals(TransferLogLevel.INFO, log.entries.value.last().level)
    org.junit.Assert.assertTrue(log.entries.value.last().detail.contains("192.168.1.8:39817"))
    assertEquals("LAN+WIFI_DIRECT", TransferModes.describe(TransferModes.ALL))
  }

  @Test fun `only in-flight phases are active`() {
    TransferPhase.entries.forEach { phase ->
      assertEquals(
        phase !in setOf(TransferPhase.IDLE, TransferPhase.COMPLETE, TransferPhase.FAILED),
        phase.isActiveTransferPhase,
      )
    }
  }
}
