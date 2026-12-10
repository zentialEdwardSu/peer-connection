package com.betterhv.peer.android

import kotlinx.coroutines.flow.MutableSharedFlow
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

  fun checkPermission() {
    if (!isLost && !permission()) invalidate()
  }

  final override fun close() {
    invalidate()
    if (released.compareAndSet(false, true)) releaseResource()
  }

  protected abstract fun releaseResource()
}
