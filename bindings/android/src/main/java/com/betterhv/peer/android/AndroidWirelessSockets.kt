package com.betterhv.peer.android

import java.net.Inet4Address
import kotlinx.coroutines.flow.MutableSharedFlow
import java.util.concurrent.atomic.AtomicBoolean

internal abstract class AndroidWirelessLease(
  private val permission: () -> Boolean,
) : WirelessBinding {
  private val ended = AtomicBoolean()
  private val released = AtomicBoolean()
  private val needsExclusiveSource = AtomicBoolean()
  final override val lost = MutableSharedFlow<Unit>(replay = 1)
  final override val isLost: Boolean get() = ended.get()

  fun invalidate() {
    if (ended.compareAndSet(false, true)) lost.tryEmit(Unit)
  }

  fun checkPermission() {
    if (!isLost && !permission()) invalidate()
  }

  fun requireVerifiedSource(): Boolean {
    needsExclusiveSource.set(true)
    return !isLost && verifiedSourceUnchanged()
  }

  fun verifiedSourceUnchanged(): Boolean {
    if (!needsExclusiveSource.get()) return true
    return runCatching {
      val local = localAddress as? Inet4Address ?: return false
      val interfaces = P2pIpv4.current()
      val selected = interfaces.singleOrNull {
        it.index == interfaceIndex && it.address == local && it.prefix == prefixLength
      } ?: return false
      selected.exclusive(interfaces, remoteAddress)
    }.getOrDefault(false)
  }

  final override fun close() {
    invalidate()
    if (released.compareAndSet(false, true)) releaseResource()
  }

  protected abstract fun releaseResource()
}
