package com.betterhv.transport.windows

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID

internal enum class WfdKind(val wire: Int) {
  QUERY(1), JOIN_STA(2), START_AP(3), FIND_GC(4), JOIN_GC(5), ANSWER(6), CANCEL(7), RELEASE(8), RECOVER(9),
  CAPS(0x8001), UP(0x8002), FOUND(0x8003), SCAN_END(0x8004), CEREMONY(0x8005), DONE(0x8006),
  FAILED(0x8007), LOST(0x8008),
}

internal enum class WfdTag(val wire: Int) {
  SSID(1), PASS(2), AEP(3), PAIR_KIND(4), PIN(5), CONSENT(6), GUID(7), LUID(8), IF_INDEX(9),
  LOCAL(10), REMOTE(11), ERROR_DOMAIN(12), ERROR_VALUE(13), MODES(14), REMAINING(15), TARGET(16),
}

internal class WfdFrame(
  val kind: WfdKind,
  val requestId: Long,
  val generation: Long,
  val leaseId: Long = 0,
  val status: Int = 0,
  val fields: Map<WfdTag, ByteArray> = emptyMap(),
) {
  fun bytes(tag: WfdTag): ByteArray = fields[tag] ?: wfdFailure(14, "Missing wireless event field")

  fun number(tag: WfdTag): Long = bytes(tag).reversed().fold(0L) { n, byte -> (n shl 8) or byte.toUByte().toLong() }

  fun string(tag: WfdTag): String = bytes(tag).decodeToString(throwOnInvalidSequence = true)
}

internal object WfdWire {
  const val ABI = 0x00010000
  const val LIMIT = 4096
  private const val HEADER = 40
  private const val TAG_HEADER = 3

  fun guid(id: UUID): ByteArray = ByteBuffer.allocate(16).putLong(id.mostSignificantBits)
    .putLong(id.leastSignificantBits).array()

  fun integer(value: Long, size: Int = 4): ByteArray =
    ByteArray(size) { index -> (value ushr (index * 8)).toByte() }

  fun encode(frame: WfdFrame): ByteArray {
    val length = HEADER + frame.fields.values.sumOf { TAG_HEADER + it.size }
    if (length > LIMIT) wfdFailure(18, "Wireless frame exceeds budget")
    validate(frame)
    return ByteBuffer.allocate(length).order(ByteOrder.LITTLE_ENDIAN).apply {
      putInt(length).putShort(1).putShort(0).putShort(frame.kind.wire.toShort()).putShort(0)
      putInt(frame.status).putLong(frame.requestId).putLong(frame.generation).putLong(frame.leaseId)
      for ((tag, bytes) in frame.fields.entries.sortedBy { it.key.wire }) {
        put(tag.wire.toByte()).putShort(bytes.size.toShort()).put(bytes)
      }
    }.array()
  }

  fun decode(data: ByteArray): WfdFrame {
    if (data.size > LIMIT) wfdFailure(18, "Wireless frame exceeds budget")
    if (data.size < HEADER) wfdFailure(14, "Truncated wireless frame")
    val input = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
    if (input.int != data.size) wfdFailure(14, "Incorrect wireless frame length")
    if (input.short.toInt() != 1 || input.short.toInt() != 0) wfdFailure(1, "Unsupported wireless ABI")
    val kind = WfdKind.entries.firstOrNullByCode(input.short.toUShort().toInt())
    if (input.short.toInt() != 0) wfdFailure(14, "Reserved wireless flags")
    val status = input.int
    val request = input.long
    val generation = input.long
    val lease = input.long
    val fields = linkedMapOf<WfdTag, ByteArray>()
    var previous = 0
    while (input.hasRemaining()) {
      if (input.remaining() < TAG_HEADER) wfdFailure(14, "Truncated wireless tag")
      val tag = input.get().toUByte().toInt()
      val size = input.short.toUShort().toInt()
      if (tag <= previous || size > input.remaining()) wfdFailure(14, "Malformed wireless tag")
      previous = tag
      val field = WfdTag.entries.firstOrNull { it.wire == tag } ?: wfdFailure(14, "Unknown wireless tag")
      fields[field] = ByteArray(size).also(input::get)
    }
    return WfdFrame(kind, request, generation, lease, status, fields).also(::validate)
  }

  private fun List<WfdKind>.firstOrNullByCode(code: Int): WfdKind =
    firstOrNull { it.wire == code } ?: wfdFailure(14, "Unknown wireless operation")

  private val requestTags = mapOf(
    WfdKind.QUERY to emptySet(), WfdKind.RECOVER to emptySet(), WfdKind.RELEASE to emptySet(),
    WfdKind.START_AP to setOf(WfdTag.CONSENT, WfdTag.REMAINING),
    WfdKind.FIND_GC to setOf(WfdTag.REMAINING),
    WfdKind.JOIN_STA to setOf(WfdTag.SSID, WfdTag.PASS, WfdTag.CONSENT, WfdTag.REMAINING),
    WfdKind.JOIN_GC to setOf(WfdTag.AEP, WfdTag.CONSENT, WfdTag.REMAINING),
    WfdKind.ANSWER to setOf(WfdTag.CONSENT, WfdTag.TARGET),
    WfdKind.CANCEL to setOf(WfdTag.TARGET),
  )
  private val interfaceTags = setOf(WfdTag.GUID, WfdTag.LUID, WfdTag.IF_INDEX, WfdTag.LOCAL)
  private val errors = setOf(1, 2, 3, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 18, 20, 21, 24, 26)

  private fun validate(frame: WfdFrame) {
    if (frame.requestId <= 0 || frame.generation <= 0 || frame.leaseId < 0) {
      wfdFailure(14, "Invalid wireless frame identity")
    }
    val fields = frame.fields
    if (fields.any { (tag, bytes) -> !validField(tag, bytes) }) wfdFailure(14, "Invalid wireless field")
    val tags = fields.keys
    val request = requestTags[frame.kind]
    val valid = if (request != null) {
      frame.status == 0 && ((frame.kind == WfdKind.RELEASE) == (frame.leaseId > 0)) &&
        (tags == request || (frame.kind == WfdKind.ANSWER && tags == request + WfdTag.PIN &&
          frame.number(WfdTag.CONSENT) == 1L))
    } else {
      validEvent(frame, tags)
    }
    if (!valid) wfdFailure(14, "Invalid wireless frame shape")
  }

  private fun validEvent(frame: WfdFrame, tags: Set<WfdTag>): Boolean {
    val result = when (frame.kind) {
      WfdKind.UP -> frame.leaseId > 0 && (tags == interfaceTags || tags == interfaceTags + WfdTag.REMOTE ||
        tags == interfaceTags + setOf(WfdTag.SSID, WfdTag.PASS))
      WfdKind.FOUND -> frame.leaseId == 0L &&
        (tags == setOf(WfdTag.AEP) || tags == setOf(WfdTag.AEP, WfdTag.SSID))
      WfdKind.CEREMONY -> frame.leaseId == 0L &&
        if (frame.fields[WfdTag.PAIR_KIND]?.single()?.toInt() == 2) {
          tags == setOf(WfdTag.AEP, WfdTag.PAIR_KIND, WfdTag.PIN)
        } else tags == setOf(WfdTag.AEP, WfdTag.PAIR_KIND)
      WfdKind.CAPS -> frame.leaseId == 0L && tags == setOf(WfdTag.MODES)
      WfdKind.SCAN_END -> frame.leaseId == 0L && tags.isEmpty()
      WfdKind.DONE -> tags.isEmpty()
      WfdKind.FAILED, WfdKind.LOST -> return frame.status in errors &&
        (frame.kind != WfdKind.LOST || frame.leaseId > 0) &&
        (tags.isEmpty() || tags == setOf(WfdTag.ERROR_DOMAIN, WfdTag.ERROR_VALUE))
      else -> false
    }
    return result && frame.status == 0
  }

  private fun validField(tag: WfdTag, bytes: ByteArray): Boolean = when (tag) {
    WfdTag.SSID -> bytes.size in 1..32
    WfdTag.PASS -> bytes.size in 8..63 && bytes.all { it in 32..126 }
    WfdTag.AEP -> bytes.size in 1..1024 && 0.toByte() !in bytes &&
      runCatching { bytes.decodeToString(throwOnInvalidSequence = true) }.isSuccess
    WfdTag.CONSENT -> bytes.singleOrNull() in listOf(0.toByte(), 1.toByte())
    WfdTag.PAIR_KIND -> (bytes.singleOrNull()?.toInt() ?: 0) in 1..3
    WfdTag.PIN -> bytes.size in 4..8 && bytes.all { it in 48..57 }
    WfdTag.GUID -> bytes.size == 16
    WfdTag.LUID, WfdTag.TARGET -> bytes.size == 8 && bytes.any { it != 0.toByte() }
    WfdTag.LOCAL, WfdTag.REMOTE -> bytes.size == 4 || bytes.size == 16
    WfdTag.ERROR_DOMAIN -> (bytes.singleOrNull()?.toInt() ?: 0) in 1..4
    WfdTag.ERROR_VALUE -> bytes.size == 4
    WfdTag.REMAINING -> bytes.size == 4 &&
      ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).int in 1..60_000
    WfdTag.MODES -> bytes.size == 4 &&
      ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).int in 0..7
    WfdTag.IF_INDEX -> bytes.size == 4 && bytes.any { it != 0.toByte() }
  }
}

internal fun wfdFailure(status: Int, message: String): Nothing =
  throw TransportException(TransportErrorCode.fromWireCode(status), message)
