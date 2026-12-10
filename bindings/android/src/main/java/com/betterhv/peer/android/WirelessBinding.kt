package com.betterhv.peer.android

import kotlinx.coroutines.flow.Flow
import java.net.InetAddress

internal interface WirelessBinding : AutoCloseable {
  val localAddress: InetAddress
  val interfaceIndex: Int
  val isLost: Boolean
  val ssid: ByteArray?
  val passphrase: ByteArray?
  val networkHandle: Long get() = 0L
  val lost: Flow<Unit>
}
