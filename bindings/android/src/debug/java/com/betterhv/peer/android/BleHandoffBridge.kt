package com.betterhv.peer.android

import java.util.function.Consumer

/** JNI entry points reachable only from the debug library variant. */
internal object BleHandoffBridge {
  init { System.loadLibrary("peer_platform_android") }

  @JvmStatic external fun openP2p(adapter: AndroidPlatform, roleFlags: Int): Long
  @JvmStatic external fun bleHandoff(handle: Long, generation: Long, directory: String, peer: ByteArray,
    source: ByteArray, prefix: Int, index: Int, network: Long, settings: String, progress: Consumer<String>)
  @JvmStatic external fun bleHandoffLanLost(handle: Long)
}
