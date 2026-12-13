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
import java.nio.file.LinkOption
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/** Debug entry point for the app's existing, protected V5 identity and pins. */
object AndroidBleLanHandoff {
  enum class Mode(internal val argument: String, internal val stagedCodeName: String? = null) {
    PAIR("pair", "c4_pair_code.tmp"), PROVISION("provision"), RESUME("resume"),
    LAN_PAIR("lan_pair", "c3_pair_code.tmp"), REVOKE("revoke");

    val usesBle: Boolean get() = this == RESUME || this == PAIR
    val consumesCode: Boolean get() = stagedCodeName != null
  }

  private val stagedCodeClaims = mutableMapOf<File, StagedPairCode>()

  /** Keeps concurrent diagnostic activities from operating on the same staged invitation. */
  fun claimStagedPairCode(directory: File, mode: Mode): StagedPairCode? {
    val file = mode.stagedCodeName?.let { File(directory, it) } ?: return null
    return synchronized(stagedCodeClaims) {
      if (file in stagedCodeClaims) null else StagedPairCode(file).also { stagedCodeClaims[file] = it }
    }
  }

  class StagedPairCode internal constructor(private val file: File) : AutoCloseable {
    fun discard() {
      synchronized(stagedCodeClaims) {
        if (stagedCodeClaims.remove(file, this)) Files.deleteIfExists(file.toPath())
      }
    }

    override fun close() {
      synchronized(stagedCodeClaims) { stagedCodeClaims.remove(file, this) }
    }
  }

  enum class NetworkMode { LAN, P2P }

  enum class ClientMode {
    AUTO, NATIVE_GC, SPECIFIER;

    internal fun select(supported: Int): Int {
      val selection = when (this) {
        // WifiNetworkSpecifier can request system consent. Only opt in explicitly.
        AUTO, NATIVE_GC -> supported and AndroidWifiRole.GROUP_CLIENT.capabilityFlag
        SPECIFIER -> supported and AndroidWifiRole.STATION.capabilityFlag
      }
      require(selection != 0) { "Selected P2P client mode is unavailable" }
      return selection
    }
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
    val network: NetworkMode = NetworkMode.LAN,
    internal val clientMode: ClientMode? = null,
    networkNameLabel: String? = null,
  ) {
    internal val peer = peerId?.let(::parsePeer)
    internal val source = if (network == NetworkMode.LAN) parseIpv4(sourceIpv4) else ByteArray(0)
    internal val networkNameLabel: GoNetworkNameLabel?

    init {
      if (network == NetworkMode.P2P) {
        require(mode.usesBle && sourceIpv4.isEmpty() && !prewarm) { "P2P requires pair or resume without a LAN interface" }
      }
      val central = role == AndroidBleRole.CENTRAL
      if (networkNameLabel != null) {
        require(network == NetworkMode.P2P && !central) {
          "network_name requires P2P Peripheral pair or resume"
        }
      }
      this.networkNameLabel = networkNameLabel?.let(::GoNetworkNameLabel)
      require(clientMode == null || network == NetworkMode.P2P && central) {
        "client_mode requires P2P Central pair or resume"
      }
      val requiresHost = when (mode) {
        Mode.PROVISION -> central
        Mode.RESUME -> central && prewarm
        Mode.LAN_PAIR -> true
        Mode.PAIR, Mode.REVOKE -> false
      }
      require((host != null) == requiresHost) { "host does not match the selected mode and role" }
      require(mode != Mode.LAN_PAIR || central) { "LAN pairing requires the Central role" }
      require((peer != null) == !mode.consumesCode) { "peer_id does not match the selected mode" }
      if (host != null) {
        val fields = host.split(':', limit = 2)
        require(fields.size == 2 && fields[1].toIntOrNull() in 1..65535 &&
          fields[1].all { it in '0'..'9' }) { "host must be IPv4:PORT" }
        parseIpv4(fields[0])
      }
      require(port in 0..65535 && (port == 0 || !central && mode != Mode.REVOKE)) { "Invalid Peripheral port" }
      require(!udpUnavailable || !central && mode == Mode.RESUME) { "udp_unavailable requires Peripheral resume" }
      require(!prewarm || mode == Mode.RESUME) { "prewarm requires resume" }
      require(mib == 8 || mib == 100) { "mib must be 8 or 100" }
      require(timeoutMs in 100..120_000) { "timeout_ms must be in 100..120000" }
    }

    internal fun nativeSettings(): String =
      "${mode.argument} ${role.name.lowercase()} ${host ?: "-"} $port $prewarm $udpUnavailable " +
        "${mtu.argument} $mib $timeoutMs" + if (network == NetworkMode.P2P) " p2p" else ""
  }

  /**
   * Runs a LAN or P2P operation against the Wi-Fi Direct demo's app-private [directory].
   * Pairing consumes the selected mode's private one-time invitation file.
   */
  suspend fun run(context: Context, directory: File, options: Options, onProgress: (String) -> Unit) {
    val app = context.applicationContext
    var stagedCode = options.mode.stagedCodeName?.let { File(app.noBackupFilesDir, it) }
    fun takeInput(): ByteArray {
      val file = stagedCode ?: return checkNotNull(options.peer)
      stagedCode = null
      return consumeLanPairCode(file)
    }
    try {
      if (options.network == NetworkMode.P2P) {
        runP2p(app, directory, options, ::takeInput, onProgress)
        return
      }
      val platform = AndroidBleOnlyPlatform(app, unsubscribeOnDisconnect = options.role == AndroidBleRole.CENTRAL,
        protection = AndroidIdentityProtection(DEFAULT_WRAPPING_KEY_ALIAS), awaitRadioStop = true)
      val handle = openBleDiagnosticHandle(platform)
      try {
        // Signal cancellation without blocking the main thread, which delivers the advertiser stop callback.
        runBleDiagnosticProgress(1, "BLE LAN handoff", { BleHandoffBridge.bleHandoffLanLost(handle) }, onProgress) { progress ->
          val input = takeInput()
          try {
            val manager = checkNotNull(app.getSystemService(ConnectivityManager::class.java))
            val source = InetAddress.getByAddress(options.source) as Inet4Address
            val lease = selectWifiLan(manager, source)
            lease.watch(manager) { BleHandoffBridge.bleHandoffLanLost(handle) }.use {
              BleHandoffBridge.bleHandoff(handle, 1, directory.absolutePath, input, options.source,
                lease.prefix, lease.index, lease.network.networkHandle, options.nativeSettings(), progress)
            }
          } finally {
            if (options.mode.consumesCode) input.fill(0)
          }
        }
      } finally {
        NativeBridge.close(handle)
      }
    } finally {
      stagedCode?.let { withContext(NonCancellable + Dispatchers.IO) { Files.deleteIfExists(it.toPath()) } }
    }
  }

  private suspend fun runP2p(
    app: Context, directory: File, options: Options, takeInput: () -> ByteArray, onProgress: (String) -> Unit,
  ) = coroutineScope {
    val central = options.role == AndroidBleRole.CENTRAL
    val manager = checkNotNull(app.getSystemService(ConnectivityManager::class.java))
    val uplink = OriginalUplink(manager)
    val radioStages = Channel<String>(8)
    val stageReporter = launch { for (line in radioStages) onProgress(line) }
    val platform = AndroidPlatform(app, { approval ->
      val matches = if (central) approval.role != AndroidWifiRole.GROUP_OWNER
        else approval.role == AndroidWifiRole.GROUP_OWNER
      matches && uplink.preserved()
    }, AndroidIdentityProtection(DEFAULT_WRAPPING_KEY_ALIAS), preserveUplink = true,
      awaitRadioStop = true, unsubscribeOnDisconnect = central, uplinkPreserved = uplink::preserved,
      wirelessStage = { radioStages.trySend(it) }, goNetworkNameLabel = options.networkNameLabel)
    val handle = try {
      val flags = if (central) (options.clientMode ?: ClientMode.AUTO).select(platform.handoffClientFlags())
        else AndroidWifiRole.GROUP_OWNER.capabilityFlag
      BleHandoffBridge.openP2p(platform, flags)
    } catch (failure: Throwable) {
      radioStages.close()
      platform.close()
      throw failure
    }
    val cancel = { BleHandoffBridge.bleHandoffLanLost(handle) }
    try {
      uplink.watch(cancel).use {
        val completion = mutableListOf<String>()
        runBleDiagnosticProgress(2, "BLE Wi-Fi Direct handoff", cancel, { line ->
          if (line.startsWith("result=pass ") || line.startsWith("pair=complete ")) completion.add(line)
          else onProgress(line)
        }) { progress ->
          val input = takeInput()
          try {
            BleHandoffBridge.bleHandoff(handle, 1, directory.absolutePath, input, options.source,
              0, 0, 0, options.nativeSettings(), progress)
          } finally {
            if (options.mode.consumesCode) input.fill(0)
          }
        }
        withTimeout(10_000) { platform.awaitWirelessIdle() }
        radioStages.close()
        stageReporter.join()
        check(uplink.preserved()) { "Original Wi-Fi or default network changed" }
        for (line in completion) {
          onProgress(if (line.startsWith("result=pass ")) "$line sta_preserved=true" else line)
        }
      }
    } finally {
      try {
        NativeBridge.close(handle)
        withContext(NonCancellable) { withTimeout(10_000) { platform.awaitWirelessIdle() } }
      } finally {
        radioStages.close()
      }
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
      Files.newInputStream(file.toPath(), LinkOption.NOFOLLOW_LINKS).use { input ->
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

/** Holds the original network identities and routes for the duration of a P2P run. */
private class OriginalUplink(private val manager: ConnectivityManager) {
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
