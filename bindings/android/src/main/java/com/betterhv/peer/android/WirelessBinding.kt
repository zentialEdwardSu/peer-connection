package com.betterhv.peer.android

import kotlinx.coroutines.flow.Flow
import java.net.InetAddress

internal interface WirelessBinding : AutoCloseable {
  val localAddress: InetAddress
  val interfaceIndex: Int
  val isLost: Boolean
  val ssid: ByteArray?
  val passphrase: ByteArray?
  val operatingFrequencyMhz: Int get() = 0
  val networkHandle: Long get() = 0L
  val prefixLength: Int get() = 0
  val remoteAddress: InetAddress? get() = null
  val lost: Flow<Unit>
}
