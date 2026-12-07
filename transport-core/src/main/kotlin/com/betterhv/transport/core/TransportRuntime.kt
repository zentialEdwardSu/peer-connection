package com.betterhv.transport.core

import com.betterhv.transport.core.session.CommandRegistry
import com.betterhv.transport.core.session.TransportClient
import com.betterhv.transport.core.session.TransportHost
import com.betterhv.transport.core.session.TransportServer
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
      .also { it.installRuntime(profile, config.snapshot()) }

  fun <F : Any> newServer(
    parentScope: CoroutineScope,
    codec: WireCodec<F>,
    host: TransportHost<F>,
    tcpPort: Int = config.lanPort,
    discoveryPort: Int = config.discoveryPort,
    enablePipes: Boolean = false,
  ): TransportServer<F> =
    TransportServer(parentScope, codec, host, config.snapshot(), tcpPort, discoveryPort, enablePipes = enablePipes)
      .also { it.installRuntime(profile) }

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
