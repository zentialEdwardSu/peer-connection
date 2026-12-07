package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportErrorCode.ERROR_MESSAGE_TOO_LARGE
import com.betterhv.transport.core.TransportErrorCode.ERROR_PROTOCOL_MISMATCH
import com.betterhv.transport.core.TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL
import com.betterhv.transport.core.TransportException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.HexFormat

class UpgradeCodecV1Test {
  private val hex = HexFormat.of()
  private val id = ByteArray(16).also { it[15] = 1 }
  private val digest = "00".repeat(32)
  private val nonce = "01".repeat(16)
  private val quic = "12000430020200130020${"02".repeat(32)}140003616c70"

  @Test
  fun a2FrozenOpcodesPhasesAndConditionalFields() {
    frozen(
      UpgradeOpcode.CAPS, "01", "001e", "0100017302000163030001010400010105000101060002afc81500022000",
      1 to "73", 2 to "63", 3 to "01", 4 to "01", 5 to "01", 6 to "afc8", 21 to "2000",
    )
    for ((role, mode) in listOf("01" to "01", "02" to "03")) {
      frozen(UpgradeOpcode.PROPOSE, "02", "0011", "060002afc8070001${mode}08000101090001$role",
        6 to "afc8", 7 to mode, 8 to "01", 9 to role)
    }
    frozen(UpgradeOpcode.ACCEPT, "03", "0023", "0f0020$digest", 15 to digest)
    frozen(UpgradeOpcode.READY, "04", "001f", "0a00047f0000010b0002ffff0e0010$nonce",
      10 to "7f000001", 11 to "ffff", 14 to nonce)
    val ip6 = "fe800000000000000000000000000001"
    frozen(
      UpgradeOpcode.READY, "04", "006a", "0a0010${ip6}0b000200010c0001780d000831323334353637380e0010$nonce$quic",
      10 to ip6, 11 to "0001", 12 to "78", 13 to "3132333435363738", 14 to nonce,
      18 to "30020200", 19 to "02".repeat(32), 20 to "616c70",
    )
    frozen(UpgradeOpcode.READY_ACK, "05", "003a", "0e0010${nonce}0f0020${digest}10000100",
      14 to nonce, 15 to digest, 16 to "00")
    frozen(
      UpgradeOpcode.READY_ACK, "05", "006a", "0e0010${nonce}0f0020${digest}10000100$quic",
      14 to nonce, 15 to digest, 16 to "00", 18 to "30020200", 19 to "02".repeat(32), 20 to "616c70",
    )
    frozen(UpgradeOpcode.READY_ACK, "05", "0027", "0f0020${digest}10000101", 15 to digest, 16 to "01")
    for ((opcode, wire) in listOf(UpgradeOpcode.ATTACH to "06", UpgradeOpcode.COMMIT to "08")) {
      for (phase in listOf("00", "01")) {
        frozen(opcode, wire, "0027", "0f0020${digest}100001$phase", 15 to digest, 16 to phase)
      }
    }
    for (phase in listOf("00", "01")) {
      frozen(UpgradeOpcode.PROBE, "07", "0017", "0e0010${nonce}100001$phase", 14 to nonce, 16 to phase)
    }
    frozen(UpgradeOpcode.REJECT, "09", "0005", "110002000c", 17 to "000c")
    frozen(UpgradeOpcode.ABORT, "0a", "0005", "110002000b", 17 to "000b")
    frozen(UpgradeOpcode.TIMEOUT, "0b", "0005", "1100020006", 17 to "0006")
  }

  @Test
  fun a2RejectsNoncanonicalAndOverbudgetMessages() {
    val terminal = UpgradeMessage(UpgradeOpcode.REJECT, id, mapOf(17 to hex.parseHex("ffff")))
    val encoded = UpgradeCodecV1.encode(terminal)
    val decoded = UpgradeCodecV1.decode(encoded)
    assertEquals(ERROR_PROTOCOL_MISMATCH, decoded.reason())
    assertEquals(65535, decoded.number(UpgradeTag.REASON))
    invalid(byteArrayOf(), ERROR_PROTOCOL_MISMATCH)
    invalid(encoded.copyOf().also { it[0] = 2 }, ERROR_UNSUPPORTED_PROTOCOL)
    invalid(encoded.copyOf().also { it[1] = 99 }, ERROR_UNSUPPORTED_PROTOCOL)
    invalid(encoded.copyOf().also { it[17] = 0 }, ERROR_PROTOCOL_MISMATCH)
    invalid(encoded + 0.toByte(), ERROR_PROTOCOL_MISMATCH)
    invalid(raw("1100010a"), ERROR_PROTOCOL_MISMATCH)
    invalid(raw("11ffff00"), ERROR_PROTOCOL_MISMATCH)
    invalid(raw("110002000a110002000a"), ERROR_PROTOCOL_MISMATCH)
    invalid(raw("800000110002000a"), ERROR_PROTOCOL_MISMATCH)
    invalid(raw("160000"), ERROR_PROTOCOL_MISMATCH)
    invalid(raw("110002000a160000"), ERROR_UNSUPPORTED_PROTOCOL)
    val optional = raw("110002000a800001ff")
    assertArrayEquals(optional, UpgradeCodecV1.encode(UpgradeCodecV1.decode(optional)))
    val maximum = withField(terminal, 128, ByteArray(8164))
    val maximumBytes = UpgradeCodecV1.encode(maximum)
    assertEquals(8192, maximumBytes.size)
    assertArrayEquals(maximumBytes, UpgradeCodecV1.encode(UpgradeCodecV1.decode(maximumBytes)))
    invalid(maximumBytes + 0.toByte(), ERROR_MESSAGE_TOO_LARGE)
    invalid(maximumBytes, ERROR_MESSAGE_TOO_LARGE, limit = 8191)
    val fields = (128..150).associateWith { byteArrayOf() }
    val full = UpgradeMessage(terminal.opcode, id, terminal.fields + fields)
    assertEquals(24, UpgradeCodecV1.decode(UpgradeCodecV1.encode(full)).fields.size)
    invalid(raw("110002000a" + (128..151).joinToString("") { "${it.toString(16)}0000" }), ERROR_MESSAGE_TOO_LARGE)
  }

  @Test
  fun a2BoundsIdentifiersCertificatesAndAlpn() {
    val caps = upgradeMessage(
      UpgradeOpcode.CAPS, ByteArray(16), UpgradeTag.SERVICE to "bad space".encodeToByteArray(),
      UpgradeTag.CODEC to "ok".encodeToByteArray(), UpgradeTag.MODES to byteArrayOf(0),
      UpgradeTag.CARRIERS to byteArrayOf(0), UpgradeTag.AUTH to byteArrayOf(0),
      UpgradeTag.GRACE to upgradeShort(1), UpgradeTag.MAX_CONTROL to upgradeShort(8192),
    )
    assertThrows(TransportException::class.java) { UpgradeCodecV1.encode(caps) }
    val ca = ByteArray(4096).also { hex.parseHex("30820ffc").copyInto(it) }
    val quicReady = upgradeMessage(
      UpgradeOpcode.READY, id, UpgradeTag.ADDR to byteArrayOf(1, 2, 3, 4), UpgradeTag.PORT to upgradeShort(1),
      UpgradeTag.NONCE to ByteArray(16), UpgradeTag.CA to ca, UpgradeTag.PIN to ByteArray(32),
      UpgradeTag.ALPN to ByteArray(255) { 'a'.code.toByte() },
    )
    assertEquals(4096, UpgradeCodecV1.decode(UpgradeCodecV1.encode(quicReady))[UpgradeTag.CA]?.size)
    assertThrows(TransportException::class.java) {
      UpgradeCodecV1.encode(withField(quicReady, 20, ByteArray(256) { 0x61 }))
    }
    assertThrows(TransportException::class.java) { UpgradeCodecV1.encode(withField(quicReady, 18, ca.copyOf(4097))) }
    assertThrows(TransportException::class.java) { UpgradeCodecV1.encode(withField(quicReady, 10, ByteArray(4))) }
  }

  private fun frozen(
    opcode: UpgradeOpcode,
    wire: String,
    length: String,
    body: String,
    vararg fields: Pair<Int, String>,
  ) {
    val expectedId = if (opcode == UpgradeOpcode.CAPS) ByteArray(16) else id
    val image = hex.parseHex("01$wire${hex.formatHex(expectedId)}$length$body")
    val expectedFields = fields.toMap().mapValues { hex.parseHex(it.value) }
    val decoded = UpgradeCodecV1.decode(image)
    assertEquals(opcode, decoded.opcode)
    assertArrayEquals(expectedId, decoded.upgradeId)
    assertEquals(expectedFields.keys, decoded.fields.keys)
    expectedFields.forEach { (tag, data) -> assertArrayEquals(data, decoded.fields[tag]) }
    assertArrayEquals(image, UpgradeCodecV1.encode(UpgradeMessage(opcode, expectedId, expectedFields)))
  }

  private fun raw(body: String): ByteArray =
    hex.parseHex("0109${hex.formatHex(id)}${"%04x".format(body.length / 2)}$body")

  private fun invalid(bytes: ByteArray, code: TransportErrorCode, limit: Int = 8192) {
    assertEquals(code, assertThrows(TransportException::class.java) { UpgradeCodecV1.decode(bytes, limit) }.code)
  }

  private fun withField(message: UpgradeMessage, tag: Int, bytes: ByteArray) =
    UpgradeMessage(message.opcode, message.upgradeId, message.fields + (tag to bytes))
}
