package io.peerconnection.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class GoCredentialsTest {
  @Test fun defaultNameAndPassphraseUseSeparateRandomDraws() {
    val draws = mutableListOf<Int>()
    val (ssid, passphrase) = newGoCredentials({ bytes ->
      draws.add(bytes.size)
      bytes.fill(draws.size.toByte())
    })

    assertEquals(listOf(8, 16), draws)
    assertEquals("DIRECT-PC-" + "01".repeat(8), ssid)
    assertEquals("02".repeat(16), passphrase)
  }

  @Test fun labeledNameKeepsIndependentPrefixSuffixAndPassphrase() {
    val draws = mutableListOf<Int>()
    val (ssid, passphrase) = newGoCredentials({ bytes ->
      draws.add(bytes.size)
      bytes.fill(draws.size.toByte())
    }, networkNameLabel = GoNetworkNameLabel("PeerConnect"))

    assertEquals(listOf(1, 4, 16), draws)
    assertEquals("DIRECT-01-PeerConnect-02020202", ssid)
    assertEquals("03".repeat(16), passphrase)
  }

  @Test fun labelBoundariesFitAndroidNetworkNameFormat() {
    for ((label, length) in listOf("A" to 20, "Peer_Conn-123" to 32)) {
      val (ssid, _) = newGoCredentials({ it.fill(0xab.toByte()) }, GoNetworkNameLabel(label))
      assertEquals("DIRECT-ab-$label-abababab", ssid)
      assertEquals(length, ssid.encodeToByteArray().size)
      assertTrue(Regex("^DIRECT-[A-Za-z0-9]{2}-.{1,22}$").matches(ssid))
    }
  }

  @Test fun rejectsInvalidLabelsBeforeTheyEnterGroupCreation() {
    for (label in listOf("", "x".repeat(14), "Note Link", "Note\nLink", "Note\tLink", "NotéLink", "Note.Link")) {
      assertThrows(IllegalArgumentException::class.java) {
        GoNetworkNameLabel(label)
      }
    }
  }
}
