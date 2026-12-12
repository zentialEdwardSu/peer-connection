package com.betterhv.peer.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.nio.file.Files
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** Debug entry point for the app's existing, protected V5 identity and pins. */
object AndroidBleLanHandoff {
  enum class Mode(internal val argument: String) {
    PROVISION("provision"), RESUME("resume"), LAN_PAIR("lan_pair"), REVOKE("revoke");

    val usesBle: Boolean get() = this == RESUME
  }

  class Options(
    val mode: Mode,
    val role: AndroidBleRole,
    peerId: String?,
    sourceIpv4: String,
    internal val host: String? = null,
    internal val port: Int = 0,
    internal val prewarm: Boolean = false,
    internal val udpUnavailable: Boolean = false,
    val mtu: AndroidBleBootstrapDiagnostic.Mtu = AndroidBleBootstrapDiagnostic.Mtu.NEGOTIATED,
    internal val mib: Int = 8,
    internal val timeoutMs: Int = 90_000,
  ) {
    internal val peer = peerId?.let(::parsePeer)
    internal val source = parseIpv4(sourceIpv4)

    init {
      val central = role == AndroidBleRole.CENTRAL
      val requiresHost = when (mode) {
        Mode.PROVISION -> central
        Mode.RESUME -> central && prewarm
        Mode.LAN_PAIR -> true
        Mode.REVOKE -> false
      }
      require((host != null) == requiresHost) { "host does not match the selected mode and role" }
      require(mode != Mode.LAN_PAIR || central) { "LAN pairing requires the Central role" }
      require((peer != null) == (mode != Mode.LAN_PAIR)) { "peer_id does not match the selected mode" }
      if (host != null) {
        val fields = host.split(':', limit = 2)
        require(fields.size == 2 && fields[1].toIntOrNull() in 1..65535 &&
          fields[1].all { it in '0'..'9' }) { "host must be IPv4:PORT" }
        parseIpv4(fields[0])
      }
      require(port in 0..65535 && (port == 0 || !central && mode != Mode.REVOKE)) { "Invalid Peripheral port" }
      require(!udpUnavailable || !central && mode.usesBle) { "udp_unavailable requires Peripheral resume" }
      require(!prewarm || mode.usesBle) { "prewarm requires resume" }
      require(mib == 8 || mib == 100) { "mib must be 8 or 100" }
      require(timeoutMs in 100..120_000) { "timeout_ms must be in 100..120000" }
    }

    internal fun nativeSettings(): String =
      "${mode.argument} ${role.name.lowercase()} ${host ?: "-"} $port $prewarm $udpUnavailable " +
        "${mtu.argument} $mib $timeoutMs"
  }

  /**
   * Runs a LAN operation against the same app-private [directory] used for the Wi-Fi Direct demo.
   * LAN pairing consumes the app's private one-time invitation file.
   */
  suspend fun run(context: Context, directory: File, options: Options, onProgress: (String) -> Unit) {
    val app = context.applicationContext
    var stagedCode = if (options.mode == Mode.LAN_PAIR) File(app.noBackupFilesDir, "c3_pair_code.tmp") else null
    try {
      val platform = AndroidBleOnlyPlatform(app, unsubscribeOnDisconnect = options.role == AndroidBleRole.CENTRAL,
        protection = AndroidIdentityProtection(DEFAULT_WRAPPING_KEY_ALIAS), awaitRadioStop = true)
      val handle = openBleDiagnosticHandle(platform)
      try {
        // Signal cancellation without blocking the main thread, which delivers the advertiser stop callback.
        runBleDiagnosticProgress(1, "BLE LAN handoff", { NativeBridge.bleHandoffLanLost(handle) }, onProgress) { progress ->
          val codeFile = stagedCode
          stagedCode = null
          val input = codeFile?.let(::consumeLanPairCode) ?: checkNotNull(options.peer)
          try {
            val manager = checkNotNull(app.getSystemService(ConnectivityManager::class.java))
            val source = InetAddress.getByAddress(options.source) as Inet4Address
            val lease = selectWifiLan(manager, source)
            lease.watch(manager) { NativeBridge.bleHandoffLanLost(handle) }.use {
              NativeBridge.bleHandoff(handle, 1, directory.absolutePath, input, options.source,
                lease.prefix, lease.index, lease.network.networkHandle, options.nativeSettings(), progress)
            }
          } finally {
            if (codeFile != null) input.fill(0)
          }
        }
      } finally {
        NativeBridge.close(handle)
      }
    } finally {
      stagedCode?.let { withContext(NonCancellable + Dispatchers.IO) { Files.deleteIfExists(it.toPath()) } }
    }
  }

  private fun parsePeer(value: String): ByteArray {
    require(value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
      "peer_id must be a 64-digit hexadecimal PeerId"
    }
    return ByteArray(32) { value.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
  }

  private fun parseIpv4(value: String): ByteArray {
    val parts = value.split('.', limit = 5)
    require(parts.size == 4 && parts.all {
      it.length in 1..3 && (it.length == 1 || it.first() != '0') && it.all { ch -> ch in '0'..'9' } &&
        it.toInt() <= 255
    }) { "Expected a numeric IPv4 address" }
    return ByteArray(4) { parts[it].toInt().toByte() }
  }
}

/** Consumes exactly six ASCII digits with an optional LF or CRLF. */
internal fun consumeLanPairCode(file: File): ByteArray {
  val code = ByteArray(6)
  try {
    try {
      file.inputStream().use { input ->
        for (index in code.indices) {
          val digit = input.read()
          require(digit in '0'.code..'9'.code) { "Invalid LAN pairing code file" }
          code[index] = digit.toByte()
        }
        val suffix = input.read()
        require(suffix == -1 || (suffix == '\n'.code || suffix == '\r'.code && input.read() == '\n'.code) &&
          input.read() == -1) { "Invalid LAN pairing code file" }
      }
    } finally {
      Files.deleteIfExists(file.toPath())
    }
    return code
  } catch (failure: Throwable) {
    code.fill(0)
    throw failure
  }
}

private data class WifiLan(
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
private fun selectWifiLan(manager: ConnectivityManager, source: Inet4Address): WifiLan =
  manager.allNetworks.mapNotNull { network ->
    if (!manager.getNetworkCapabilities(network).isWifiLan()) return@mapNotNull null
    val properties = manager.getLinkProperties(network) ?: return@mapNotNull null
    val name = properties.interfaceName ?: return@mapNotNull null
    val address = properties.linkAddresses.singleOrNull { it.address == source && it.prefixLength in 1..32 }
      ?: return@mapNotNull null
    val index = NetworkInterface.getByName(name)?.index?.takeIf { it > 0 } ?: return@mapNotNull null
    WifiLan(network, source, address.prefixLength, name, index)
  }.singleOrNull() ?: error("Select an IPv4 address on exactly one connected Wi-Fi network")
