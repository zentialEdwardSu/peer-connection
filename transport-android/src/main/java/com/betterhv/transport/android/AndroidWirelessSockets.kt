package com.betterhv.transport.android

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.p2p.P2pDataPlane
import com.betterhv.transport.core.spi.WirelessBinding
import kotlinx.coroutines.flow.MutableSharedFlow
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

internal abstract class AndroidWirelessLease(
  private val permission: () -> Boolean,
) : WirelessBinding {
  private val ended = AtomicBoolean()
  private val released = AtomicBoolean()
  final override val lost = MutableSharedFlow<Unit>(replay = 1)
  final override val isLost: Boolean get() = ended.get()

  fun invalidate() {
    if (ended.compareAndSet(false, true)) lost.tryEmit(Unit)
  }

  protected fun requireLive() {
    checkPermission()
    if (isLost) androidWirelessError(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Wireless lease lost")
  }

  fun checkPermission() {
    if (!isLost && !permission()) invalidate()
  }

  final override fun close() {
    invalidate()
    if (released.compareAndSet(false, true)) releaseResource()
  }

  protected abstract fun releaseResource()
}

internal fun listenBound(address: InetAddress): ServerSocket = ServerSocket().useOnFailure {
  bind(InetSocketAddress(address, 0))
}

internal fun P2pDataPlane.connectBound(
  remote: InetSocketAddress,
  timeoutMs: Int,
  createBoundSocket: () -> Socket,
): Socket = createBoundSocket().useOnFailure {
  require(isBound && !isConnected)
  val source = localAddress
  configure(this)
  connect(remote, timeoutMs)
  require(localAddress == source && inetAddress == remote.address)
  if (remote.address is Inet6Address && remote.address.isLinkLocalAddress) {
    require((inetAddress as? Inet6Address)?.scopeId == (remote.address as Inet6Address).scopeId)
  }
}

internal inline fun <T : AutoCloseable> T.useOnFailure(operation: T.() -> Unit): T {
  try {
    operation()
    return this
  } catch (failure: Throwable) {
    runCatching { close() }
    throw failure
  }
}
