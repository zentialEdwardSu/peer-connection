package com.betterhv.transport.core

import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.Direction
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.pairing.PairingInitiator
import com.betterhv.transport.core.pairing.PairingResponder
import com.betterhv.transport.core.wire.BinaryFrame
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.PairingData
import com.betterhv.transport.core.wire.WireCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.SecureRandom
import java.util.HexFormat

/** Byte fixtures produced by the parent implementation with fixed keys, nonces, and SRP randomness. */
class WireCompatibilityTest {
  private val hex = HexFormat.of()

  @Test
  fun sessionKeyLabelsAndFragmentedHelloMatchLegacyBytes() {
    val pairingKey = bytes(32, 1)
    val clientNonce = bytes(16, 3)
    val keyId = SessionKeys.keyId(pairingKey)
    assertEquals(28559, keyId)
    val keys = SessionKeys.derive(pairingKey, keyId, clientNonce, bytes(16, 33), bytes(8, 49))
    assertHex("ecfbd94a63acbd4c955f136889351884d92de2b78a4573fa6aa4c05e2217e357", keys.helloKey)
    assertHex("af54f417ac33e872fb41de6ccdb9ecd9fe3dd15715827ada9374a5f184656b64", keys.replyKey)
    assertHex("31bb9e3787b9b5dbc74a223919a9c5c09395925a14c55db5ac82197d981046d9", keys.directionKey(Direction.C2S))
    assertHex("892eb3bc82930d8ce910627be7e40fd7d1521132e68b04196754cbde54772c86", keys.directionKey(Direction.S2C))
    assertHex("66aec8b24a192073274c01a648b1d3f340587a23b68a95cff75199e5dce762a4", keys.ticketKey)
    assertHex(
      "aa4e3711104c6caca345c22d9d913ddfd578a02273646c3601da68a7d60841d9",
      keys.linkKey(Direction.C2S, "tcp", bytes(32, 17)),
    )
    val header = RecordCodec.Header(RecordCodec.FLAG_HELLO or RecordCodec.FLAG_ENCRYPTED, keyId, 0, 0, 1)
    val payload = hex.parseHex("080422016128013a020a00488002")
    val records = RecordCodec.seal(keys.helloKey, header, payload, 18, clientNonce)
    assertEquals(2, records.size)
    assertHex(
      "4e4c04032c006f8f0000000000000000000000000000000100000002030405060708090a0b0c0d0e0f101112" +
        "fde0a79f6a9ec167b1e75105307b4b0c6d68",
      records[0],
    )
    assertHex(
      "4e4c04032c006f8f0000000000000000000000000000000100010002030405060708090a0b0c0d0e0f101112" +
        "b4912125bc156ca180379bc9",
      records[1],
    )
    assertArrayEquals(payload, RecordCodec.open(keys.helloKey, records))
  }

  @Test
  fun srpUsesTheInnerEncodedTranscriptAndMatchesLegacyProofs() {
    val codec = object : WireCodec<BinaryFrame> by DefaultBinaryWireCodec {
      override fun pairingTranscript(message: PairingData): ByteArray = when (message) {
        is PairingData.Init -> field(1, message.deviceId.encodeToByteArray()) +
          field(2, message.deviceName.encodeToByteArray()) + field(3, message.clientPublic)
        is PairingData.Challenge -> field(1, message.deviceId.encodeToByteArray()) +
          field(2, message.deviceName.encodeToByteArray()) + field(3, message.salt) + field(4, message.serverPublic)
        else -> error("Only the first two pairing flights belong to the transcript")
      }
    }
    val initiator = PairingInitiator("123456", "alpha", "A", random(1), codec)
    val responder = PairingResponder("123456", "beta", "B", random = random(33), codec = codec, clock = { 1000L })
    val init = initiator.start()
    val challenge = responder.onInit(init)
    val confirm = initiator.onChallenge(challenge)
    val (result, outcome) = responder.onConfirm(confirm)
    assertHex(
      "6d8edd6050597b7f47512cb9bc04d350cce44c139d7ca516a5b55b4719b8d5df",
      (confirm.data as PairingData.Confirm).clientProof,
    )
    assertHex(
      "f1f88671e29a994b1905f81bbbff3a6e7a8dfff64dbe110678c796ff926d2e8d",
      (result.data as PairingData.Result).serverProof,
    )
    val key = initiator.onResult(result).psk
    assertArrayEquals(checkNotNull(outcome).psk, key)
    assertHex("cdc2d7debda9d64923e7dd0c82b6a72308c83cf6ced1468c8250b12c71b8b2a8", key)
  }

  private fun bytes(size: Int, first: Int): ByteArray = ByteArray(size) { (first + it).toByte() }

  private fun assertHex(expected: String, actual: ByteArray) = assertEquals(expected, hex.formatHex(actual))

  private fun random(first: Int): SecureRandom = object : SecureRandom() {
    private var next = first
    override fun nextBytes(bytes: ByteArray) {
      for (index in bytes.indices) bytes[index] = next++.toByte()
    }
  }

  private fun field(number: Int, bytes: ByteArray): ByteArray {
    val tag = ((number shl 3) or 2).toByte()
    val length = bytes.size
    val header = if (length < 128) {
      byteArrayOf(tag, length.toByte())
    } else {
      byteArrayOf(tag, (length or 128).toByte(), (length ushr 7).toByte())
    }
    return header + bytes
  }
}
