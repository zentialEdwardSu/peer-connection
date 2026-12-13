package com.betterhv.peer.android

import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

internal data class P2pIpv4(
  val name: String,
  val index: Int,
  val address: Inet4Address,
  val prefix: Int,
) {
  fun covers(peer: InetAddress): Boolean =
    peer is Inet4Address && peer != address && usable(peer) && usable(address) &&
      isHost(address, prefix) && isHost(peer, prefix) && samePrefix(address, peer, prefix)

  fun exclusive(interfaces: List<P2pIpv4>, remote: InetAddress?): Boolean =
    index > 0 && prefix in 1..32 && usable(address) && isHost(address, prefix) &&
      this in interfaces && (remote == null || covers(remote)) &&
      interfaces.none {
        (it.index != index || it.name != name) &&
          (it.prefix !in 1..32 || samePrefix(address, it.address, minOf(prefix, it.prefix)))
      }

  companion object {
    fun current(): List<P2pIpv4> = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
      .filter { it.isUp && !it.isLoopback }
      .flatMap { iface ->
        iface.interfaceAddresses.mapNotNull { entry ->
          val ip = entry.address as? Inet4Address ?: return@mapNotNull null
          if (ip.isAnyLocalAddress) return@mapNotNull null
          P2pIpv4(iface.name, iface.index, ip, entry.networkPrefixLength.toInt())
        }
      }

    private fun usable(address: Inet4Address): Boolean =
      address.address[0].toUByte().toInt() in 1..223 &&
        !address.isLoopbackAddress && !address.isLinkLocalAddress

    private fun isHost(address: Inet4Address, prefix: Int): Boolean {
      if (prefix !in 1..32) return false
      if (prefix >= 31) return true
      val hostMask = (1u shl (32 - prefix)) - 1u
      val ip = address.address.fold(0u) { value, byte -> (value shl 8) or byte.toUByte().toUInt() }
      val host = ip and hostMask
      return host != 0u && host != hostMask
    }
  }
}
