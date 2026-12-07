package com.betterhv.transport.core.session

import com.betterhv.transport.core.spi.WirelessBinding
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import java.net.Inet6Address
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

internal enum class TcpUpgradeMode(val wire: Int, val listenerBit: Int, val dialerBit: Int, val medium: LinkMedium) {
  LAN(1, 1, 1, LinkMedium.LAN),
  AUTONOMOUS_GO(2, 2, 4, LinkMedium.WFD),
  LEGACY_AP(3, 8, 16, LinkMedium.WFD),
}

internal enum class UpgradeListener(val wire: Int) {
  INITIATOR(1), RESPONDER(2);

  fun matches(session: ProtocolSession): Boolean = session.initiator == (this == INITIATOR)
}

internal data class TcpUpgradePlan(
  val mode: TcpUpgradeMode,
  val listener: UpgradeListener,
  val localDriver: Int = if (mode == TcpUpgradeMode.LEGACY_AP) 2 else 1,
)

internal data class UpgradeNetworkImpact(
  val mayInterrupt: Boolean,
  val credentialsAvailableBeforeInterrupt: Boolean,
  val authorized: Boolean,
  val authorizationCurrent: () -> Boolean = { authorized },
)

internal data class UpgradeCredentials(val ssid: ByteArray, val passphrase: ByteArray)

internal class UpgradeListenBinding(
  val address: InetAddress,
  val credentials: UpgradeCredentials? = null,
  val lease: AutoCloseable? = null,
  val newListener: (() -> ServerSocket)? = null,
)

internal class UpgradeDialBinding(
  val remoteAddress: InetAddress,
  val localAddress: InetAddress,
  val lease: AutoCloseable? = null,
  val newSocket: (() -> Socket)? = null,
  val interfaceIndex: Int = (localAddress as? Inet6Address)?.scopeId ?: 0,
)

/** The runtime explicitly registers a driver. Merely negotiating bit 29 cannot change a network. */
internal interface TcpUpgradeDriver {
  val modes: Int
  fun preflight(plan: TcpUpgradePlan, listener: Boolean): UpgradeNetworkImpact
  suspend fun prepareListener(plan: TcpUpgradePlan): UpgradeListenBinding
  suspend fun dialBinding(
    plan: TcpUpgradePlan,
    address: ByteArray,
    credentials: UpgradeCredentials?,
  ): UpgradeDialBinding

  /** May decorate the ordered record carrier for diagnostics or deterministic test barriers. */
  fun candidateCarrier(link: RecordLink, dialerNonce: ByteArray, listenerSalt: ByteArray): RecordLink = link
}

internal class PlatformUpgradeLease(private val binding: WirelessBinding) : AutoCloseable {
  private val closed = CompletableDeferred<Unit>()
  val isClosed get() = closed.isCompleted

  val isLost get() = binding.isLost
  val lost get() = binding.lost

  fun trackWatcher(watcher: Job) {
    val completion = closed.invokeOnCompletion { watcher.cancel() }
    watcher.invokeOnCompletion { completion.dispose() }
  }

  override fun close() {
    if (closed.complete(Unit)) binding.close()
  }
}
