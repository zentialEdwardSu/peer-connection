package com.betterhv.peer.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AndroidBleLanHandoffOptionsTest {
  @get:Rule val directory = TemporaryFolder()
  private val peer = "ab".repeat(32)
  private val source = "192.168.1.10"

  @Test fun clientModesFilterCapabilitiesAndRequireP2pCentral() {
    val auto = AndroidBleLanHandoff.ClientMode.AUTO
    val gc = AndroidBleLanHandoff.ClientMode.NATIVE_GC
    val specifier = AndroidBleLanHandoff.ClientMode.SPECIFIER
    val station = AndroidWifiRole.STATION.capabilityFlag
    assertEquals(8, auto.select(10))
    assertEquals(8, auto.select(8))
    assertEquals(8, gc.select(10))
    assertEquals(2, specifier.select(10))
    // An Android device that supports only the consent-based Specifier must fail Auto mode.
    assertThrows(IllegalArgumentException::class.java) { auto.select(station) }
    assertEquals(station, specifier.select(station))
    assertThrows(IllegalArgumentException::class.java) { gc.select(2) }
    assertThrows(IllegalArgumentException::class.java) { specifier.select(8) }
    assertThrows(IllegalArgumentException::class.java) { auto.select(0) }
    val resume = AndroidBleLanHandoff.Mode.RESUME
    val p2p = AndroidBleLanHandoff.NetworkMode.P2P
    for (client in listOf(auto, gc, specifier)) {
      AndroidBleLanHandoff.Options(resume, AndroidBleRole.CENTRAL, peer, "", network = p2p, clientMode = client)
      assertThrows(IllegalArgumentException::class.java) {
        AndroidBleLanHandoff.Options(resume, AndroidBleRole.CENTRAL, peer, source, clientMode = client)
      }
      assertThrows(IllegalArgumentException::class.java) {
        AndroidBleLanHandoff.Options(resume, AndroidBleRole.PERIPHERAL, peer, "", network = p2p, clientMode = client)
      }
    }
  }

  @Test fun networkNameLabelIsAvailableForP2pPeripheralPairAndResume() {
    val p2p = AndroidBleLanHandoff.NetworkMode.P2P
    val peripheral = AndroidBleRole.PERIPHERAL
    for ((mode, peerId) in listOf(AndroidBleLanHandoff.Mode.PAIR to null, AndroidBleLanHandoff.Mode.RESUME to peer)) {
      val options = AndroidBleLanHandoff.Options(mode, peripheral, peerId, "",
        network = p2p, networkNameLabel = "NoteLink")
      assertEquals("NoteLink", options.networkNameLabel?.value)
      assertEquals("${mode.argument} peripheral - 0 false false 0 8 90000 p2p", options.nativeSettings())
    }
  }

  @Test fun networkNameLabelRejectsLanCentralRevokeAndInvalidLabels() {
    val pair = AndroidBleLanHandoff.Mode.PAIR
    val p2p = AndroidBleLanHandoff.NetworkMode.P2P
    val peripheral = AndroidBleRole.PERIPHERAL
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(pair, peripheral, null, source, networkNameLabel = "NoteLink")
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(pair, AndroidBleRole.CENTRAL, null, "",
        network = p2p, networkNameLabel = "NoteLink")
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(AndroidBleLanHandoff.Mode.REVOKE, peripheral, peer, "",
        network = p2p, networkNameLabel = "NoteLink")
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(pair, peripheral, null, "",
        network = p2p, networkNameLabel = "Note Link")
    }
  }

  @Test fun provisioningRequiresAnExplicitCentralHostAndEncodesNoSecrets() {
    val settings = AndroidBleLanHandoff.Options(AndroidBleLanHandoff.Mode.PROVISION, AndroidBleRole.CENTRAL,
      peer, source, host = "192.168.1.20:18080")
    assertEquals("provision central 192.168.1.20:18080 0 false false 0 8 90000", settings.nativeSettings())
    assertArrayEquals(ByteArray(32) { 0xab.toByte() }, settings.peer)
    assertArrayEquals(byteArrayOf(192.toByte(), 168.toByte(), 1, 10), settings.source)
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(AndroidBleLanHandoff.Mode.PROVISION, AndroidBleRole.CENTRAL, peer, source)
    }
  }

  @Test fun resumeSupportsColdAndPrewarmedRoles() {
    val mode = AndroidBleLanHandoff.Mode.RESUME
    val central = AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, peer, source)
    val warm = AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, peer, source,
      host = "192.168.1.20:18080", prewarm = true, mib = 100)
    val peripheral = AndroidBleLanHandoff.Options(mode, AndroidBleRole.PERIPHERAL, peer, source, port = 18080,
      udpUnavailable = true, mtu = AndroidBleBootstrapDiagnostic.Mtu.FORCE_23)
    assertEquals("resume central - 0 false false 0 8 90000", central.nativeSettings())
    assertEquals("resume central 192.168.1.20:18080 0 true false 0 100 90000", warm.nativeSettings())
    assertEquals("resume peripheral - 18080 false true 23 8 90000", peripheral.nativeSettings())
  }

  @Test fun rejectsColdOverridesAndInvalidNetworkArguments() {
    val mode = AndroidBleLanHandoff.Mode.RESUME
    for (host in listOf("192.168.1.20:18080", "host.local:18080", "192.168.1.20:65536", "192.168.01.20:18080")) {
      assertThrows(IllegalArgumentException::class.java) {
        AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, peer, source, host = host,
          prewarm = host != "192.168.1.20:18080")
      }
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.PERIPHERAL, peer, source, timeoutMs = 99)
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.PERIPHERAL, "invalid", source)
    }
  }

  @Test fun lanPairRequiresACentralHostAndRejectsAnIntentPeerId() {
    val mode = AndroidBleLanHandoff.Mode.LAN_PAIR
    val host = "192.168.1.20:18080"
    val options = AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, null, source, host = host)
    assertNull(options.peer)
    assertFalse(mode.usesBle)
    assertEquals("lan_pair central 192.168.1.20:18080 0 false false 0 8 90000", options.nativeSettings())
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, null, source)
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.PERIPHERAL, null, source, host = host)
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, peer, source, host = host)
    }
  }

  @Test fun firstBlePairSupportsBothRolesAndTakesNoIntentCredentialOrEndpoint() {
    val mode = AndroidBleLanHandoff.Mode.PAIR
    val central = AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, null, source)
    val peripheral = AndroidBleLanHandoff.Options(mode, AndroidBleRole.PERIPHERAL, null, source, port = 18080)
    assertEquals("pair central - 0 false false 0 8 90000", central.nativeSettings())
    assertEquals("pair peripheral - 18080 false false 0 8 90000", peripheral.nativeSettings())
    assertEquals(true, mode.usesBle)
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, peer, source)
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, null, source, host = "192.168.1.20:18080")
    }
  }

  @Test fun p2pRolesUseNoLanSourceOrHostOverride() {
    val p2p = AndroidBleLanHandoff.NetworkMode.P2P
    val pair = AndroidBleLanHandoff.Options(AndroidBleLanHandoff.Mode.PAIR, AndroidBleRole.PERIPHERAL,
      null, "", port = 18080, network = p2p)
    val resume = AndroidBleLanHandoff.Options(AndroidBleLanHandoff.Mode.RESUME, AndroidBleRole.CENTRAL,
      peer, "", mib = 100, network = p2p)
    assertEquals("pair peripheral - 18080 false false 0 8 90000 p2p", pair.nativeSettings())
    assertEquals("resume central - 0 false false 0 100 90000 p2p", resume.nativeSettings())
    assertArrayEquals(ByteArray(0), resume.source)
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(AndroidBleLanHandoff.Mode.RESUME, AndroidBleRole.CENTRAL,
        peer, source, network = p2p)
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(AndroidBleLanHandoff.Mode.RESUME, AndroidBleRole.CENTRAL,
        peer, "", host = "192.168.1.20:18080", prewarm = true, network = p2p)
    }
  }

  @Test fun revokeRequiresAPublicPeerIdAndRejectsAHost() {
    val mode = AndroidBleLanHandoff.Mode.REVOKE
    val options = AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, peer, source)
    assertFalse(mode.usesBle)
    assertEquals("revoke central - 0 false false 0 8 90000", options.nativeSettings())
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, null, source)
    }
    assertThrows(IllegalArgumentException::class.java) {
      AndroidBleLanHandoff.Options(mode, AndroidBleRole.CENTRAL, peer, source, host = "192.168.1.20:18080")
    }
  }

  @Test fun consumesAndDeletesAValidCodeWithOrWithoutALineEnding() {
    for (suffix in listOf("", "\n", "\r\n")) {
      val file = directory.newFile("c3_pair_code.tmp")
      file.writeText("012345$suffix")
      assertArrayEquals("012345".encodeToByteArray(), consumeLanPairCode(file))
      assertFalse(file.exists())
    }
  }

  @Test fun deletesMalformedCodeFilesAndReportsAFixedError() {
    for (input in listOf("12345", "0123456", "012345 ", "012345\r", "012345\nsecret-marker", "01234x", "１２３４５６")) {
      val file = directory.newFile("c3_pair_code.tmp")
      file.writeText(input)
      val failure = assertThrows(IllegalArgumentException::class.java) { consumeLanPairCode(file) }
      assertEquals("Invalid LAN pairing code file", failure.message)
      assertFalse(file.exists())
    }
  }

  @Test fun earlyAbortDiscardsOnlyTheInvitationForTheClaimedMode() {
    val c4 = directory.newFile("c4_pair_code.tmp")
    val c3 = directory.newFile("c3_pair_code.tmp")
    val unrelated = directory.newFile("identity")
    val pair = checkNotNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, AndroidBleLanHandoff.Mode.PAIR))
    val lan = checkNotNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, AndroidBleLanHandoff.Mode.LAN_PAIR))

    pair.discard()
    assertFalse(c4.exists())
    assertTrue(c3.exists())
    assertTrue(unrelated.exists())

    c4.createNewFile()
    lan.discard()
    assertFalse(c3.exists())
    assertTrue(c4.exists())
    assertTrue(unrelated.exists())
  }

  @Test fun otherModesAndAnOldClaimCannotDiscardANewInvitation() {
    val mode = AndroidBleLanHandoff.Mode.PAIR
    val file = directory.newFile("c4_pair_code.tmp").apply { writeText("123456") }
    val first = checkNotNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, mode))
    assertNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, mode))
    for (other in listOf(AndroidBleLanHandoff.Mode.RESUME, AndroidBleLanHandoff.Mode.PROVISION,
      AndroidBleLanHandoff.Mode.REVOKE)) {
      assertNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, other))
    }

    assertArrayEquals("123456".encodeToByteArray(), consumeLanPairCode(file))
    file.writeText("654321")
    first.close()
    val next = checkNotNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, mode))
    first.close()
    first.discard()
    assertNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, mode))
    assertTrue(file.exists())
    next.discard()
    assertFalse(file.exists())
  }

  @Test fun discardingAMissingInvitationReleasesTheClaim() {
    val mode = AndroidBleLanHandoff.Mode.PAIR
    val claim = checkNotNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, mode))
    claim.discard()
    checkNotNull(AndroidBleLanHandoff.claimStagedPairCode(directory.root, mode)).close()
  }
}
