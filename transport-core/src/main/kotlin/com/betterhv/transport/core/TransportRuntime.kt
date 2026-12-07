package com.betterhv.transport.core

import com.betterhv.transport.core.session.CommandRegistry
import com.betterhv.transport.core.session.PeerConnection
import com.betterhv.transport.core.session.PlatformTcpDriver
import com.betterhv.transport.core.session.TcpUpgradeMode
import com.betterhv.transport.core.session.TcpUpgradePlan
import com.betterhv.transport.core.session.UpgradeListener
import com.betterhv.transport.core.session.failUpgrade
import com.betterhv.transport.core.spi.QuicEngineProvider
import com.betterhv.transport.core.spi.WirelessDriver
import com.betterhv.transport.core.spi.validQuicAlpn
import com.betterhv.transport.core.session.TransportClient
import com.betterhv.transport.core.session.TransportHost
import com.betterhv.transport.core.session.TransportServer
import com.betterhv.transport.core.session.TcpUpgradeDriver
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CoroutineScope

class TransportRuntime(
  config: TransportConfig,
  val serviceId: String,
  val codecId: String,
  val options: UpgradeOptions = UpgradeOptions(),
) {
  private val config = config.copy(
    minorMin = 0,
    minorMax = 1,
    tcpControlMagic = config.tcpControlMagic.copyOf(),
    discoveryMagic = config.discoveryMagic.copyOf(),
    p2pCredentialsLabel = if (config.p2pCredentialsLabel == TransportConfig.DEFAULT.p2pCredentialsLabel) {
      "${config.kdfDomain}/p2p/credentials"
    } else {
      config.p2pCredentialsLabel
    },
  )
  private val profile = UpgradeProfile.create(serviceId, codecId, options)
  @Volatile private var tcpDriver: TcpUpgradeDriver? = null

  private var quicRegistration: Pair<QuicEngineProvider, String>? = null

  @Synchronized
  @JvmSynthetic
  internal fun installQuic(provider: QuicEngineProvider, alpn: String): AutoCloseable {
    require(validQuicAlpn(alpn)) { "Invalid QUIC ALPN" }
    if (quicRegistration != null) failUpgrade(TransportErrorCode.ERROR_BUSY, "QUIC provider already registered")
    val registration = provider to alpn
    quicRegistration = registration
    return AutoCloseable {
      synchronized(this) {
        if (quicRegistration === registration) quicRegistration = null
      }
    }
  }

  @Synchronized
  internal fun quicProvider(): Pair<QuicEngineProvider, String>? = quicRegistration

  @Synchronized
  @JvmSynthetic
  internal fun installWireless(driver: WirelessDriver): AutoCloseable {
    if (tcpDriver != null) failUpgrade(TransportErrorCode.ERROR_BUSY, "Wireless provider already registered")
    val provider = PlatformTcpDriver(driver)
    require(provider.modes in 2..30 && provider.modes and 1 == 0)
    tcpDriver = provider
    return AutoCloseable {
      synchronized(this) {
        if (tcpDriver === provider) {
          tcpDriver = null
          provider.revoked.value = true
        }
      }
    }
  }

  @JvmSynthetic
  internal suspend fun beginWireless(peer: PeerConnection<*>, wireMode: Int, listen: Boolean, localDriver: Int) {
    if (!peer.isLive()) failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Connection is no longer current")
    val provider = tcpDriver as? PlatformTcpDriver
      ?: failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "No wireless provider")
    val coordinator = peer.upgradeCoordinator?.takeIf { it.usesDriver(provider) }
      ?: failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Connection belongs to another provider")
    val mode = when {
      wireMode == 2 && (localDriver == 1 || localDriver == 3 && !listen) -> TcpUpgradeMode.AUTONOMOUS_GO
      wireMode == 3 && localDriver == 2 -> TcpUpgradeMode.LEGACY_AP
      else -> failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Unsupported local driver selection")
    }
    val listener = if (listen == peer.session.initiator) UpgradeListener.INITIATOR else UpgradeListener.RESPONDER
    coordinator.request(TcpUpgradePlan(mode, listener, localDriver))
  }
  private var upgradeClock: () -> Long = { System.nanoTime() / 1_000_000 }
  private var wallClock: () -> Long = System::currentTimeMillis

  @JvmSynthetic
  internal fun installTcpDriver(
    driver: TcpUpgradeDriver,
    clock: () -> Long = upgradeClock,
    wallClock: () -> Long = this.wallClock,
  ) {
    check(tcpDriver == null)
    require(driver.modes in 1..31)
    upgradeClock = clock
    this.wallClock = wallClock
    tcpDriver = driver
  }

  init {
    require(config.major == 4 && config.version == 4) { "The runtime requires protocol and record version 4" }
    require(validUpgradeId(serviceId) && validUpgradeId(codecId)) { "Invalid service or codec identifier" }
  }

  fun <F : Any> newClient(
    scope: CoroutineScope,
    codec: WireCodec<F>,
    deviceId: String,
    deviceName: String,
    commands: CommandRegistry<F> = CommandRegistry(),
    enablePipes: Boolean = false,
  ): TransportClient<F> =
    TransportClient(scope, codec, deviceId, deviceName, config.snapshot(), commands, enablePipes)
      .also { client ->
        client.installRuntime(profile, config.snapshot())
        client.installTcpDriver({ tcpDriver }, upgradeClock, wallClock)
      }

  fun <F : Any> newServer(
    parentScope: CoroutineScope,
    codec: WireCodec<F>,
    host: TransportHost<F>,
    tcpPort: Int = config.lanPort,
    discoveryPort: Int = config.discoveryPort,
    enablePipes: Boolean = false,
  ): TransportServer<F> =
    TransportServer(parentScope, codec, host, config.snapshot(), tcpPort, discoveryPort, enablePipes = enablePipes)
      .also { server ->
        server.installRuntime(profile)
        server.installTcpDriver({ tcpDriver }, upgradeClock, wallClock)
      }

  private fun TransportConfig.snapshot() =
    copy(tcpControlMagic = tcpControlMagic.copyOf(), discoveryMagic = discoveryMagic.copyOf())
}

internal class UpgradeProfile private constructor(
  val serviceId: String,
  val codecId: String,
  val options: UpgradeOptions,
) {
  companion object {
    @JvmSynthetic
    internal fun create(serviceId: String, codecId: String, options: UpgradeOptions) =
      UpgradeProfile(serviceId, codecId, options)
  }
}

internal fun validUpgradeId(value: String): Boolean = UPGRADE_ID_PATTERN.matches(value)

private val UPGRADE_ID_PATTERN = Regex("[A-Za-z0-9._/-]{1,64}")
