package com.betterhv.transport.core

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class TransferIdTest {
  @Test
  fun transferIdKeepsUuidWireBytes() {
    val value = "00112233-4455-6677-8899-aabbccddeeff"
    val id = TransferId.parse(value)
    assertEquals(value, id.toString())
    assertContentEquals(
      byteArrayOf(
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        -0x78, -0x67, -0x56, -0x45, -0x34, -0x23, -0x12, -0x01,
      ),
      id.toByteArray(),
    )
  }
}
