package com.betterhv.peer.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.atomic.AtomicBoolean

internal class AndroidHandoffRoutes(context: Context) : AutoCloseable {
  class Route(val lan: WifiLan?, val uplink: OriginalUplink?, val watch: AutoCloseable)

  private val manager = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
  private var active: Route? = null
  private var closed = false

  @Synchronized fun open(network: AndroidHandoffNetwork, source: Inet4Address?, lost: () -> Unit): Route {
    check(!closed && active == null) { "A handoff route is already active or the SDK is closed" }
    val route = if (network == AndroidHandoffNetwork.LAN) {
      val lan = selectWifiLan(manager, source)
      Route(lan, null, lan.watch(manager, lost))
    } else {
      val uplink = OriginalUplink(manager)
      Route(null, uplink, uplink.watch(lost))
    }
    active = route
    return route
  }

  @Synchronized fun preserved(): Boolean = !closed && active?.uplink?.preserved() != false

  @Synchronized fun release(route: Route) {
    if (active === route) {
      active = null
      route.watch.close()
    }
  }

  @Synchronized override fun close() {
    closed = true
    active?.let { runCatching { release(it) } }
  }
}

internal data class WifiLan(
  val network: Network,
  val source: Inet4Address,
  val prefix: Int,
  val interfaceName: String,
  val index: Int,
) {
  private fun matches(properties: LinkProperties?): Boolean =
    properties?.interfaceName == interfaceName &&
      properties.linkAddresses.any { it.address == source && it.prefixLength == prefix }

  fun watch(manager: ConnectivityManager, lost: () -> Unit): AutoCloseable {
    val callback = object : ConnectivityManager.NetworkCallback() {
      override fun onLost(changed: Network) {
        if (changed == network) lost()
      }

      override fun onCapabilitiesChanged(changed: Network, capabilities: NetworkCapabilities) {
        if (changed == network && !capabilities.isWifiLan()) lost()
      }

      override fun onLinkPropertiesChanged(changed: Network, properties: LinkProperties) {
        if (changed == network && !matches(properties)) lost()
      }
    }
    val request = NetworkRequest.Builder()
      .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
      .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
      .build()
    manager.registerNetworkCallback(request, callback)
    val subscription = AutoCloseable { runCatching { manager.unregisterNetworkCallback(callback) } }
    try {
      // Recheck after registering so setup races fail closed before JNI can use the lease.
      if (!manager.getNetworkCapabilities(network).isWifiLan() ||
        !matches(manager.getLinkProperties(network)) || NetworkInterface.getByName(interfaceName)?.index != index) {
        lost()
      }
    } catch (failure: Throwable) {
      subscription.close()
      throw failure
    }
    return subscription
  }
}

private fun NetworkCapabilities?.isWifiLan(): Boolean = this != null &&
  hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

@Suppress("DEPRECATION") // Enumerate Wi-Fi even when mobile data is the default network.
internal fun selectWifiLan(manager: ConnectivityManager, source: Inet4Address? = null): WifiLan =
  manager.allNetworks.mapNotNull { network ->
    if (!manager.getNetworkCapabilities(network).isWifiLan()) return@mapNotNull null
    val properties = manager.getLinkProperties(network) ?: return@mapNotNull null
    val name = properties.interfaceName ?: return@mapNotNull null
    val address = properties.linkAddresses.singleOrNull { it.address is Inet4Address && (source == null || it.address == source) && it.prefixLength in 1..32 }
      ?: return@mapNotNull null
    val index = NetworkInterface.getByName(name)?.index?.takeIf { it > 0 } ?: return@mapNotNull null
    WifiLan(network, address.address as Inet4Address, address.prefixLength, name, index)
  }.singleOrNull() ?: error("Select an IPv4 address on exactly one connected Wi-Fi network")

/** Holds the original network identities and routes for the duration of a P2P run. */
internal class OriginalUplink(private val manager: ConnectivityManager) {
  private val defaultNetwork = manager.activeNetwork
  private val defaultLinks = defaultNetwork?.let(manager::getLinkProperties)
  private val wifi = findWifi()
  private val changed = AtomicBoolean()

  @Suppress("DEPRECATION")
  private fun findWifi(): Map<Network, LinkProperties> =
    manager.allNetworks.mapNotNull { network ->
      val caps = manager.getNetworkCapabilities(network)
      if (caps.isWifiLan()) {
        manager.getLinkProperties(network)?.let { network to it }
      } else null
    }.toMap()

  fun preserved(): Boolean = !changed.get() && manager.activeNetwork == defaultNetwork &&
    sameLinks(defaultNetwork?.let(manager::getLinkProperties), defaultLinks) &&
    wifi.all { (network, links) -> sameLinks(manager.getLinkProperties(network), links) }

  fun watch(lost: () -> Unit): AutoCloseable {
    fun checkUplink() {
      if (!preserved() && changed.compareAndSet(false, true)) lost()
    }
    val defaults = object : ConnectivityManager.NetworkCallback() {
      override fun onAvailable(network: Network) = checkUplink()
      override fun onLost(network: Network) = checkUplink()
      override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = checkUplink()
    }
    val station = object : ConnectivityManager.NetworkCallback() {
      override fun onLost(network: Network) {
        if (network in wifi && changed.compareAndSet(false, true)) lost()
      }
      override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
        if (network in wifi) checkUplink()
      }
    }
    manager.registerDefaultNetworkCallback(defaults)
    try {
      manager.registerNetworkCallback(NetworkRequest.Builder()
        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
        .build(), station)
    } catch (failure: Throwable) {
      manager.unregisterNetworkCallback(defaults)
      throw failure
    }
    checkUplink()
    return AutoCloseable {
      manager.unregisterNetworkCallback(station)
      manager.unregisterNetworkCallback(defaults)
    }
  }

  private fun sameLinks(current: LinkProperties?, previous: LinkProperties?): Boolean =
    current?.interfaceName == previous?.interfaceName &&
      current?.linkAddresses?.toSet() == previous?.linkAddresses?.toSet() &&
      current?.routes?.toSet() == previous?.routes?.toSet()
}
