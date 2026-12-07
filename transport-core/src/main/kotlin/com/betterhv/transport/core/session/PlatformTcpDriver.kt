package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.spi.WirelessAttempt
import com.betterhv.transport.core.spi.WirelessBinding
import com.betterhv.transport.core.spi.WirelessDriver
import kotlinx.coroutines.flow.MutableStateFlow
import java.net.InetAddress

internal class PlatformTcpDriver(private val driver: WirelessDriver) : TcpUpgradeDriver {
  override val modes = driver.modes
  val revoked = MutableStateFlow(false)

  // The real, possibly suspending preflight runs at the permitted operation, with attempt identity.
  override fun preflight(plan: TcpUpgradePlan, listener: Boolean) = UpgradeNetworkImpact(false, true, true)

  override suspend fun prepareListener(plan: TcpUpgradePlan): UpgradeListenBinding = error("Missing attempt")
  override suspend fun dialBinding(
    plan: TcpUpgradePlan,
    address: ByteArray,
    credentials: UpgradeCredentials?,
  ): UpgradeDialBinding = error("Missing attempt")

  suspend fun inspect(attempt: WirelessAttempt): UpgradeNetworkImpact {
    checkRegistered()
    return driver.preflight(attempt).let {
      UpgradeNetworkImpact(
        it.mayInterrupt, it.credentialsAvailableBeforeInterrupt, it.authorized, it.authorizationCurrent,
      )
    }
  }

  suspend fun listen(attempt: WirelessAttempt): UpgradeListenBinding = prepare(attempt, null, null) { binding ->
    val ssid = binding.ssid ?: failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Missing group SSID")
    val passphrase =
      binding.passphrase ?: failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Missing group passphrase")
    val credentials = UpgradeCredentials(
      ssid.copyOf(), passphrase.copyOf(),
    )
    UpgradeListenBinding(binding.localAddress, credentials, PlatformUpgradeLease(binding), binding::newBoundListener)
  }

  suspend fun dial(
    attempt: WirelessAttempt,
    address: ByteArray,
    credentials: UpgradeCredentials?,
  ): UpgradeDialBinding {
    val remote = InetAddress.getByAddress(address)
    return prepare(attempt, remote, credentials) { binding ->
      UpgradeDialBinding(
        remote, binding.localAddress, PlatformUpgradeLease(binding), binding::newBoundSocket, binding.interfaceIndex,
      )
    }
  }

  private suspend fun <T> prepare(
    attempt: WirelessAttempt,
    remote: InetAddress?,
    credentials: UpgradeCredentials?,
    take: (WirelessBinding) -> T,
  ): T {
    attempt.authorizeSideEffect()
    val binding = driver.prepare(attempt, remote, credentials?.ssid?.copyOf(), credentials?.passphrase?.copyOf())
    try {
      attempt.authorizeSideEffect()
      return take(binding)
    } catch (error: Throwable) {
      runCatching { binding.close() }
      throw error
    }
  }

  fun checkRegistered() {
    if (revoked.value) failUpgrade(TransportErrorCode.ERROR_CANCELLED, "Wireless provider revoked")
  }
}
