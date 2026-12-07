package com.betterhv.transport.windows

import com.betterhv.transport.core.spi.WirelessBinding
import com.betterhv.transport.core.p2p.P2pDataPlane
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

internal class WindowsWfdSession(
  private val api: WfdApi,
  adapter: UUID,
  private val ownsAddress: (InetAddress, Int) -> Boolean = ::windowsOwnsAddress,
) : AutoCloseable {
  internal class Result(val terminal: WfdFrame, val lease: WirelessBinding?)

  private class Pending(val generation: Long) {
    val events = Channel<WfdFrame>(64)
    val terminal = CompletableDeferred<Unit>()
    var lease: WindowsWfdLease? = null
    var abandoned = false
  }

  private val handle = api.open(adapter)
  private val monitor = Any()
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private val pending = mutableMapOf<Long, Pending>()
  private val leases = mutableMapOf<Long, WindowsWfdLease>()
  private val retiring = mutableMapOf<Long, Long>()
  private val cleanup = Mutex()
  private val closed = AtomicBoolean()
  private var next = 0L

  init {
    scope.launch {
      try {
        while (isActive && !closed.get()) {
          api.poll(handle, 200)?.let { packet ->
            try {
              route(WfdWire.decode(packet))
            } finally {
              packet.fill(0)
            }
          }
        }
      } finally {
        close()
      }
    }
  }

  suspend fun request(
    kind: WfdKind,
    generation: Long,
    fields: Map<WfdTag, ByteArray> = emptyMap(),
    leaseId: Long = 0,
    handleEvent: suspend (WfdFrame, Long) -> Unit = { _, _ -> },
  ): Result {
    currentCoroutineContext().ensureActive()
    val operation = Pending(generation)
    val id = synchronized(monitor) {
      val id = nextId()
      pending[id] = operation
      try {
        submit(WfdFrame(kind, id, generation, leaseId, fields = fields))
      } catch (failure: Throwable) {
        pending.remove(id)
        throw failure
      }
      id
    }
    var finished = false
    try {
      for (event in operation.events) {
        when (event.kind) {
          WfdKind.FOUND, WfdKind.CEREMONY -> handleEvent(event, id)
          WfdKind.FAILED -> {
            finished = true
            val native = event.fields[WfdTag.ERROR_DOMAIN]?.let {
              " / native ${event.number(WfdTag.ERROR_DOMAIN)}:${event.number(WfdTag.ERROR_VALUE)}"
            }.orEmpty()
            wfdFailure(event.status, "Windows wireless ${kind.name} failed (${event.status}$native)")
          }
          WfdKind.CAPS, WfdKind.UP, WfdKind.SCAN_END, WfdKind.DONE -> {
            finished = true
            return Result(event, synchronized(monitor) { operation.lease })
          }
          else -> wfdFailure(14, "Unexpected Windows wireless event")
        }
      }
      wfdFailure(11, "Windows wireless session closed")
    } finally {
      val cancellable = kind in cancellableKinds
      val abandoned = synchronized(monitor) {
        operation.abandoned = true
        operation.events.close()
        if (finished || operation.terminal.isCompleted || !cancellable) {
          pending.remove(id)
        } else if (!closed.get()) {
          scope.launch { cancelAbandoned(id, operation) }
        }
        if (!finished) operation.lease else null
      }
      abandoned?.close()
    }
  }

  private fun route(event: WfdFrame) {
    synchronized(monitor) {
      if (closed.get()) return
      if (event.kind == WfdKind.LOST) {
        leases[event.leaseId]
          ?.takeIf { it.generation == event.generation && it.requestId == event.requestId }
          ?.markLost()
        return
      }
      val operation = pending[event.requestId]?.takeIf { it.generation == event.generation }
      if (event.kind == WfdKind.UP) {
        if (operation == null || operation.abandoned) {
          release(event.leaseId, event.generation)
        } else {
          publishLease(event, operation)
        }
      }
      if (operation == null) return
      if (event.kind != WfdKind.CEREMONY && event.kind != WfdKind.FOUND) {
        operation.terminal.complete(Unit)
        if (operation.abandoned) pending.remove(event.requestId)
      }
      if (!operation.abandoned && !operation.events.trySend(event).isSuccess) {
        operation.events.close()
        operation.lease?.close()
      }
    }
  }

  private fun publishLease(event: WfdFrame, operation: Pending) {
    val bound = try {
      WindowsWfdLease(event, ownsAddress, ::release)
    } catch (error: Exception) {
      operation.events.close(error)
      release(event.leaseId, event.generation)
      return
    }
    operation.lease = bound
    leases[event.leaseId] = bound
  }

  private suspend fun cancelAbandoned(id: Long, operation: Pending) {
    val fields = mapOf(WfdTag.TARGET to WfdWire.integer(id, 8))
    while (!operation.terminal.isCompleted && !closed.get()) {
      if (runCatching { request(WfdKind.CANCEL, operation.generation, fields) }.isSuccess) return
      delay(50)
    }
  }

  private fun release(id: Long, generation: Long) {
    synchronized(monitor) {
      if (!closed.get() && retiring.putIfAbsent(id, generation) == null) {
        scope.launch { cleanup.withLock { releasePending() } }
      }
    }
  }

  private suspend fun releasePending() {
    val targets = synchronized(monitor) { retiring.toMap() }
    for ((id, generation) in targets) {
      if (runCatching { request(WfdKind.RELEASE, generation, leaseId = id) }.isSuccess) cleared(id)
    }
  }

  private fun cleared(id: Long) {
    synchronized(monitor) {
      retiring.remove(id)
      leases.remove(id)
    }
  }

  suspend fun recover(generation: Long, remainingMillis: Long, authorize: () -> Unit) {
    withTimeoutOrNull(remainingMillis) {
      cleanup.withLock {
        val abandoned = synchronized(monitor) { pending.values.filter { it.abandoned } }
        abandoned.forEach { it.terminal.await() }
        authorize()
        releasePending()
        val unresolved = synchronized(monitor) { retiring.keys.toList() }
        authorize()
        request(WfdKind.RECOVER, generation)
        unresolved.forEach(::cleared)
      }
    } ?: wfdFailure(6, "Windows wireless recovery exceeded the upgrade deadline")
  }

  private fun nextId(): Long {
    if (closed.get()) wfdFailure(11, "Windows wireless session closed")
    if (next == Long.MAX_VALUE) wfdFailure(21, "Windows wireless request ID space exhausted")
    return ++next
  }

  private fun submit(frame: WfdFrame) {
    val bytes = WfdWire.encode(frame)
    try {
      api.submit(handle, bytes)
    } finally {
      bytes.fill(0)
    }
  }

  override fun close() {
    if (!closed.compareAndSet(false, true)) return
    synchronized(monitor) {
      pending.values.forEach {
        it.events.close()
        it.terminal.cancel()
      }
      leases.values.forEach { it.markLost() }
      leases.clear()
      retiring.clear()
    }
    try {
      api.close(handle)
    } finally {
      scope.cancel()
    }
  }

  private companion object {
    val cancellableKinds = setOf(WfdKind.FIND_GC, WfdKind.JOIN_STA, WfdKind.START_AP, WfdKind.JOIN_GC)
  }
}

private class WindowsWfdLease(
  event: WfdFrame,
  private val ownsAddress: (InetAddress, Int) -> Boolean,
  private val release: (Long, Long) -> Unit,
) : WirelessBinding {
  val generation = event.generation
  val requestId = event.requestId
  private val id = event.leaseId
  private val lostFlag = AtomicBoolean()
  private val released = AtomicBoolean()
  private val end = MutableSharedFlow<Unit>(replay = 1)
  override val lost = end
  override val isLost get() = lostFlag.get()
  override val interfaceIndex = event.number(WfdTag.IF_INDEX).toInt()
  override val localAddress: InetAddress = InetAddress.getByAddress(event.bytes(WfdTag.LOCAL)).let { address ->
    if (address is Inet6Address && address.isLinkLocalAddress) {
      if (interfaceIndex <= 0) wfdFailure(3, "Windows link-local address lacks an interface scope")
      Inet6Address.getByAddress(null, address.address, interfaceIndex)
    } else address
  }
  override val ssid = event.fields[WfdTag.SSID]
  override val passphrase = event.fields[WfdTag.PASS]

  init {
    checkInterface()
  }

  fun markLost() {
    if (lostFlag.compareAndSet(false, true)) end.tryEmit(Unit)
  }

  override fun newBoundSocket(): Socket {
    if (ssid != null) wfdFailure(2, "Windows group owner does not dial")
    checkInterface()
    return Socket().closeOnFailure { bind(InetSocketAddress(this@WindowsWfdLease.localAddress, 0)) }
  }

  override fun newBoundListener(): ServerSocket {
    if (ssid == null) wfdFailure(2, "Windows group client does not listen")
    checkInterface()
    return ServerSocket().closeOnFailure { bind(InetSocketAddress(localAddress, 0)) }
  }

  private fun checkInterface() {
    if (isLost || !ownsAddress(localAddress, interfaceIndex)) {
      markLost()
      wfdFailure(26, "Windows wireless interface no longer holds the leased address")
    }
  }

  override fun close() {
    markLost()
    if (released.compareAndSet(false, true)) {
      passphrase?.fill(0)
      release(id, generation)
    }
  }
}

private fun windowsOwnsAddress(address: InetAddress, index: Int): Boolean {
  if (index <= 0 || address.isAnyLocalAddress || address.isLoopbackAddress || address.isMulticastAddress) return false
  val interfaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
  val owners = interfaces.filter { adapter -> adapter.isUp && adapter.inetAddresses.toList().any { it == address } }
  return if (address is Inet6Address && address.isLinkLocalAddress) owners.any { it.index == index }
  else owners.singleOrNull()?.index == index
}

internal fun P2pDataPlane.connectBound(
  remote: InetSocketAddress,
  timeoutMs: Int,
  createBoundSocket: () -> Socket,
): Socket = createBoundSocket().closeOnFailure {
  require(isBound && !isConnected)
  val source = localAddress
  configure(this)
  connect(remote, timeoutMs)
  require(localAddress == source && inetAddress == remote.address)
  if (remote.address is Inet6Address && remote.address.isLinkLocalAddress) {
    require((inetAddress as? Inet6Address)?.scopeId == (remote.address as Inet6Address).scopeId)
  }
}

private inline fun <T : AutoCloseable> T.closeOnFailure(action: T.() -> Unit): T {
  try {
    action()
    return this
  } catch (error: Throwable) {
    runCatching { close() }
    throw error
  }
}
