package io.peerconnection.android

import java.nio.ByteBuffer
import java.util.UUID

/** GATT uses the dynamic UUID as the actual service, while Control and CCCD stay fixed. */
internal object DynamicBleHint {
  private const val PREFIX = -0x2c90856e6bae0000L // d36f7a91-9452
  private const val PREFIX_MASK = -0x10000L

  fun uuid(hint: ByteArray): UUID {
    require(valid(hint)) { "Invalid Bluetooth discovery hint" }
    val bytes = ByteBuffer.wrap(hint)
    return UUID(PREFIX or (bytes.short.toLong() and 0xffff), bytes.long)
  }

  fun fromUuid(uuid: UUID): ByteArray? {
    val high = uuid.mostSignificantBits
    if (high and PREFIX_MASK != PREFIX) return null
    return ByteBuffer.allocate(10).putShort(high.toShort()).putLong(uuid.leastSignificantBits)
      .array().takeIf(::valid)
  }

  private fun valid(hint: ByteArray): Boolean {
    if (hint.size != 10) return false
    val flags = hint[1].toInt()
    val reserved = when (hint[0]) {
      0xd1.toByte() -> 0x80
      0xd2.toByte() -> if (flags and 0x20 == 0 || flags and 0x12 == 0x12) 0xc0 else return false
      0xd3.toByte() -> if (flags and 0x92 == 0x92) 0 else return false
      0xd4.toByte() -> {
        if (flags and 0x10 == 0) return false
        if (flags and 0x40 != 0 && flags and 0x22 != 0) return false
        if (flags and 0x20 != 0 && flags and 0x12 != 0x12) return false
        0x80
      }
      else -> return false
    }
    return flags and reserved == 0 && flags and 0x0c != 0 &&
      (2..5).any { hint[it] != 0.toByte() }
  }
}
