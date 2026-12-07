package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportErrorCode.ERROR_INVALID_ENDPOINT
import com.betterhv.transport.core.TransportErrorCode.ERROR_MESSAGE_TOO_LARGE
import com.betterhv.transport.core.TransportErrorCode.ERROR_PROTOCOL_MISMATCH
import com.betterhv.transport.core.TransportErrorCode.ERROR_UNSUPPORTED_MODE
import com.betterhv.transport.core.TransportErrorCode.ERROR_UNSUPPORTED_PROTOCOL
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.validUpgradeId
import java.net.InetAddress
import java.nio.ByteBuffer

const val FEATURE_LINK_UPGRADE: Int = 1 shl 29

internal enum class UpgradeOpcode(val wireCode: Int, vararg val required: UpgradeTag) {
  CAPS(1, UpgradeTag.SERVICE, UpgradeTag.CODEC, UpgradeTag.MODES, UpgradeTag.CARRIERS, UpgradeTag.AUTH,
    UpgradeTag.GRACE, UpgradeTag.MAX_CONTROL),
  PROPOSE(2, UpgradeTag.GRACE, UpgradeTag.MODE, UpgradeTag.CARRIER, UpgradeTag.LISTENER),
  ACCEPT(3, UpgradeTag.DIGEST),
  READY(4, UpgradeTag.ADDR, UpgradeTag.PORT, UpgradeTag.NONCE),
  READY_ACK(5, UpgradeTag.DIGEST, UpgradeTag.PHASE),
  ATTACH(6, UpgradeTag.DIGEST, UpgradeTag.PHASE),
  PROBE(7, UpgradeTag.NONCE, UpgradeTag.PHASE),
  COMMIT(8, UpgradeTag.DIGEST, UpgradeTag.PHASE),
  REJECT(9, UpgradeTag.REASON),
  ABORT(10, UpgradeTag.REASON),
  TIMEOUT(11, UpgradeTag.REASON),
}

internal enum class UpgradeTag(val wireCode: Int) {
  SERVICE(1), CODEC(2), MODES(3), CARRIERS(4), AUTH(5), GRACE(6), MODE(7), CARRIER(8), LISTENER(9),
  ADDR(10), PORT(11), SSID(12), PASS(13), NONCE(14), DIGEST(15), PHASE(16), REASON(17), CA(18),
  PIN(19), ALPN(20), MAX_CONTROL(21),
}

internal class UpgradeMessage(
  val opcode: UpgradeOpcode,
  val upgradeId: ByteArray,
  val fields: Map<Int, ByteArray>,
) {
  operator fun get(tag: UpgradeTag): ByteArray? = fields[tag.wireCode]

  fun number(tag: UpgradeTag): Int = checkNotNull(get(tag)).fold(0) { value, byte ->
    (value shl 8) or byte.toUByte().toInt()
  }

  fun reason(): TransportErrorCode = TransportErrorCode.fromWireCode(number(UpgradeTag.REASON))
}

internal class UnrecognizedUpgradeOpcode(val upgradeId: ByteArray) :
  TransportException(ERROR_UNSUPPORTED_PROTOCOL, "Unknown upgrade opcode")

internal object UpgradeCodecV1 {
  const val HEADER_BYTES = 20
  const val MAX_BYTES = 8192
  private const val VERSION = 1
  private const val ID_BYTES = 16
  private const val TLV_BYTES = 3
  private const val MAX_FIELDS = 24
  private const val OPTIONAL_TAG = 0x80
  private val wireless = setOf(UpgradeTag.SSID, UpgradeTag.PASS)
  private val quic = setOf(UpgradeTag.CA, UpgradeTag.PIN, UpgradeTag.ALPN)

  fun encode(message: UpgradeMessage, maxBytes: Int = MAX_BYTES): ByteArray {
    budget(message.fields.size <= MAX_FIELDS)
    val bodyBytes = message.fields.values.sumOf { TLV_BYTES.toLong() + it.size }
    budget(HEADER_BYTES + bodyBytes <= minOf(MAX_BYTES, maxBytes))
    validate(message)
    return ByteBuffer.allocate(HEADER_BYTES + bodyBytes.toInt()).apply {
      put(VERSION.toByte())
      put(message.opcode.wireCode.toByte())
      put(message.upgradeId)
      putShort(bodyBytes.toShort())
      for ((tag, value) in message.fields.toSortedMap()) {
        put(tag.toByte())
        putShort(value.size.toShort())
        put(value)
      }
    }.array()
  }

  fun decode(bytes: ByteArray, maxBytes: Int = MAX_BYTES): UpgradeMessage =
    readEnvelope(bytes, maxBytes).also(::validate)

  /** Only a structurally complete v1 envelope can correlate a transaction error. */
  fun readEnvelope(bytes: ByteArray, maxBytes: Int): UpgradeMessage {
    budget(bytes.size <= minOf(MAX_BYTES, maxBytes))
    structure(bytes.size >= HEADER_BYTES)
    val input = ByteBuffer.wrap(bytes)
    val version = input.get().toUByte().toInt()
    val opcode = input.get().toUByte().toInt()
    val id = ByteArray(ID_BYTES).also { input.get(it) }
    structure(input.short.toUShort().toInt() == input.remaining())
    val fields = readFields(input)
    if (version != VERSION) unsupported("Unknown upgrade version")
    val operation = UpgradeOpcode.entries.firstOrNull { it.wireCode == opcode } ?: run {
      structure(id.any { it != 0.toByte() })
      throw UnrecognizedUpgradeOpcode(id)
    }
    val message = UpgradeMessage(operation, id, fields)
    validateIdentity(message)
    return message
  }

  private fun readFields(input: ByteBuffer): Map<Int, ByteArray> {
    val fields = linkedMapOf<Int, ByteArray>()
    var previous = 0
    while (input.hasRemaining()) {
      budget(fields.size < MAX_FIELDS)
      structure(input.remaining() >= TLV_BYTES)
      val tag = input.get().toUByte().toInt()
      val length = input.short.toUShort().toInt()
      structure(tag > previous && length <= input.remaining())
      fields[tag] = ByteArray(length).also { input.get(it) }
      previous = tag
    }
    return fields
  }

  fun validate(message: UpgradeMessage) {
    val opcode = message.opcode
    validateIdentity(message)
    structure(message.fields.keys.all { it in 1..255 })
    val known = UpgradeTag.entries.filterTo(mutableSetOf()) { message[it] != null }
    val required = opcode.required.toSet()
    structure(known.containsAll(required))
    val extras = known - required
    when (opcode) {
      UpgradeOpcode.READY -> structure(extras in setOf(emptySet(), wireless, quic, wireless + quic))
      UpgradeOpcode.READY_ACK -> validateReadyAck(message, extras)
      else -> structure(extras.isEmpty())
    }
    if (message.fields.keys.any { it in (UpgradeTag.MAX_CONTROL.wireCode + 1) until OPTIONAL_TAG }) {
      unsupported("Unknown mandatory upgrade field")
    }
    known.forEach { validateField(message, it) }
    if (opcode == UpgradeOpcode.TIMEOUT) {
      structure(message.number(UpgradeTag.REASON) == TransportErrorCode.ERROR_CONNECTION_TIMEOUT.wireCode)
    }
  }

  private fun validateIdentity(message: UpgradeMessage) {
    structure(message.upgradeId.size == ID_BYTES)
    structure(message.upgradeId.all { it == 0.toByte() } == (message.opcode == UpgradeOpcode.CAPS))
  }

  private fun validateReadyAck(message: UpgradeMessage, extras: Set<UpgradeTag>) {
    val phase = checkNotNull(message[UpgradeTag.PHASE])
    structure(phase.size == 1)
    if (phase[0] == 0.toByte()) {
      val nonce = setOf(UpgradeTag.NONCE)
      structure(extras == nonce || extras == nonce + quic)
    } else {
      structure(extras.isEmpty())
    }
  }

  private fun validateField(message: UpgradeMessage, tag: UpgradeTag) {
    val value = checkNotNull(message[tag])
    when (tag) {
      UpgradeTag.SERVICE, UpgradeTag.CODEC -> structure(validUpgradeId(value.decodeToString()))
      UpgradeTag.MODES, UpgradeTag.CARRIERS, UpgradeTag.AUTH -> structure(value.size == 1)
      UpgradeTag.GRACE -> structure(value.size == 2 && message.number(tag) in 1..60_000)
      UpgradeTag.MODE -> validateChoice(message, tag, 1..3)
      UpgradeTag.CARRIER, UpgradeTag.LISTENER -> validateChoice(message, tag, 1..2)
      UpgradeTag.ADDR -> validateAddress(value)
      UpgradeTag.PORT -> endpoint(value.size == 2 && message.number(tag) != 0)
      UpgradeTag.SSID -> structure(value.size in 1..32)
      UpgradeTag.PASS -> structure(value.size in 8..63 && value.all { it in 0x20..0x7e })
      UpgradeTag.NONCE -> structure(value.size == 16)
      UpgradeTag.DIGEST, UpgradeTag.PIN -> structure(value.size == 32)
      UpgradeTag.PHASE -> structure(value.size == 1 && message.number(tag) in 0..1)
      UpgradeTag.REASON -> structure(value.size == 2 && message.number(tag) > 0)
      UpgradeTag.CA -> validateCa(value)
      UpgradeTag.ALPN -> structure(value.size in 1..255 && value.all { it in 0x21..0x7e })
      UpgradeTag.MAX_CONTROL -> structure(value.size == 2 && message.number(tag) in HEADER_BYTES..MAX_BYTES)
    }
  }

  private fun validateChoice(message: UpgradeMessage, tag: UpgradeTag, range: IntRange) {
    structure(checkNotNull(message[tag]).size == 1)
    if (message.number(tag) !in range) {
      throw TransportException(ERROR_UNSUPPORTED_MODE, "Unsupported upgrade selection")
    }
  }

  private fun validateAddress(value: ByteArray) {
    endpoint(value.size == 4 || value.size == 16)
    val address = InetAddress.getByAddress(value)
    endpoint(!address.isAnyLocalAddress && !address.isMulticastAddress)
  }

  // Check the single DER envelope. Certificate policy and trust are handled by the TLS adapter.
  private fun validateCa(value: ByteArray) {
    structure(value.size in 2..4096 && value[0] == 0x30.toByte())
    val leading = value[1].toUByte().toInt()
    if (leading < 128) {
      structure(leading == value.size - 2)
    } else {
      val width = leading and 0x7f
      structure(width in 1..2 && value.size >= 2 + width && value[2] != 0.toByte())
      val length = (2 until 2 + width).fold(0) { total, index -> (total shl 8) or value[index].toUByte().toInt() }
      structure(length >= 128 && length == value.size - 2 - width)
    }
  }

  private fun structure(valid: Boolean) {
    if (!valid) throw TransportException(ERROR_PROTOCOL_MISMATCH, "Malformed upgrade control")
  }

  private fun endpoint(valid: Boolean) {
    if (!valid) throw TransportException(ERROR_INVALID_ENDPOINT, "Invalid upgrade endpoint")
  }

  private fun budget(valid: Boolean) {
    if (!valid) throw TransportException(ERROR_MESSAGE_TOO_LARGE, "Upgrade control exceeds its budget")
  }

  private fun unsupported(message: String): Nothing = throw TransportException(ERROR_UNSUPPORTED_PROTOCOL, message)
}
