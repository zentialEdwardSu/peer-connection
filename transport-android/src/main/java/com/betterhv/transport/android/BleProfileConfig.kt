package com.betterhv.transport.android

import java.util.UUID

data class BleProfileConfig(
  val serviceUuid: UUID = UUID.fromString("b6e4f100-77b7-4d35-9f52-3b4be45c3010"),
  val controlUuid: UUID = UUID.fromString("b6e4f110-77b7-4d35-9f52-3b4be45c3010"),
  val infoUuid: UUID = UUID.fromString("b6e4f111-77b7-4d35-9f52-3b4be45c3010"),
  val cccdUuid: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb"),
  val manufacturerId: Int = 0x0B17,
) {
  init {
    require(manufacturerId in 0..0xffff)
  }
}
