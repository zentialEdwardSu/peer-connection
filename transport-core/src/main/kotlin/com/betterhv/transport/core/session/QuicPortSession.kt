
package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.spi.QuicEnginePort
import com.betterhv.transport.core.spi.QuicFlowControlledPort
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import java.nio.ByteBuffer
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** One poll worker owns dispatch. A canceled command remains charged until its terminal event. */
internal class QuicPortSession(private val port: QuicEnginePort, scope: CoroutineScope) : AutoCloseable {
  private class Pending(
    val command: QuicCommand,
    val target: Long,
    val parent: Long,
    val reply: CompletableDeferred<QuicEngineEvent>,
    val retained: AutoCloseable?,
    val permit: Semaphore,
    val opened: ((QuicEngineEvent) -> Unit)?,
    val abandoned: ((Long) -> Unit)?,
  )

  private val io = CoroutineScope(scope.coroutineContext + SupervisorJob(scope.coroutineContext[Job]))
  private val stopped = AtomicBoolean()
  private val ids = AtomicLong(1)
  private val business = Semaphore(112)
  private val control = Semaphore(16)
  private val pending = ConcurrentHashMap<Long, Pending>()
  private val engineLock = Any()
  private val parents = ConcurrentHashMap<Long, Long>()
  // Merge adjacent observed identities. A late completion may legitimately fill a hole.
  private val issuedHandles = TreeMap<Long, Long>()
  private val closed = CompletableDeferred<Unit>()
  private val events = Channel<QuicEngineEvent>(256)

  init {
    val polling = io.launch { poll() }
    polling.invokeOnCompletion { close() }
  }

  @OptIn(ExperimentalCoroutinesApi::class)
  suspend fun submit(
    command: QuicCommand,
    target: Long,
    payload: ByteArray = ByteArray(0),
    retained: AutoCloseable? = null,
    critical: Boolean = command in setOf(QuicCommand.FIN, QuicCommand.RESET, QuicCommand.RELEASE),
    pipeAdmission: Boolean = false,
    opened: ((QuicEngineEvent) -> Unit)? = null,
    abandoned: ((Long) -> Unit)? = null,
  ): QuicEngineEvent {
    val permits = if (critical) control else business
    try {
      if (stopped.get()) disconnected()
      permits.acquire()
    } catch (error: Throwable) {
      retained?.close()
      throw error
    }
    val request = ids.getAndIncrement()
    if (request <= 0 || stopped.get()) {
      permits.release()
      retained?.close()
      disconnected()
    }
    val reply = CompletableDeferred<QuicEngineEvent>()
    val parent = if (target == 0L) 0L else parents[target]
    if (parent == null) {
      retained?.close()
      permits.release()
      quicMismatch("Unknown QUIC command target")
    }
    val running = Pending(command, target, parent, reply, retained, permits, opened, abandoned)
    synchronized(engineLock) {
      pending[request] = running
      try {
        ensureOpen()
        val status = if (pipeAdmission) flowPort().submitPipeAccept(request, target)
        else port.submit(request, command.wire, target, payload)
        if (status != 0) quicFailure(TransportErrorCode.fromWireCode(status), "QUIC command rejected")
      } catch (error: Throwable) {
        if (pending.remove(request, running)) finish(running)
        throw error
      }
    }
    return try {
      reply.await()
    } catch (cancelled: CancellationException) {
      reply.cancel()
      if (reply.isCompleted && !reply.isCancelled && command.createsHandle()) {
        val completed = reply.getCompleted()
        abandon(running, completed.handle)
      }
      throw cancelled
    }
  }

  suspend fun receive(): QuicEngineEvent? {
    val result = events.receiveCatching()
    result.exceptionOrNull()?.let { throw it }
    return result.getOrNull()
  }

  fun read(handle: Long, dst: ByteArray): Int = port.read(handle, dst, dst.size)

  fun ensureOpen() {
    if (stopped.get()) disconnected()
  }

  fun installReceiveBudget(reserve: (Long, Int) -> AutoCloseable) = flowPort().installReceiveBudget(reserve)

  fun installControlReceiveBudget(reserve: (ByteBuffer) -> AutoCloseable) =
    flowPort().installControlReceiveBudget(reserve)

  private fun flowPort(): QuicFlowControlledPort =
    port as? QuicFlowControlledPort ?: quicMismatch("QUIC port must support receive credit and pipe admission")

  fun release(handle: Long, code: Long, completed: () -> Unit = {}) = retire(completed) {
    submit(QuicCommand.RELEASE, handle, quicLong(code))
  }

  fun reset(handle: Long, code: Long, completed: () -> Unit) = retire(completed) {
    submit(QuicCommand.RESET, handle, quicLong(code))
    submit(QuicCommand.RELEASE, handle, quicLong(0))
  }

  private fun retire(completed: () -> Unit, command: suspend () -> Unit) {
    val retired = AtomicBoolean()
    val finish = { if (retired.compareAndSet(false, true)) completed() }
    val retiring = io.launch {
      try {
        command()
        finish()
      } catch (error: Exception) {
        closed.invokeOnCompletion { if (it == null) finish() }
        shutdown(error)
      }
    }
    retiring.invokeOnCompletion { error ->
      if (error != null) {
        closed.invokeOnCompletion { if (it == null) finish() }
        shutdown(error)
      }
    }
  }

  fun finishSending(handle: Long) = io.async { submit(QuicCommand.FIN, handle) }

  private fun seen(handle: Long): Boolean = issuedHandles.floorEntry(handle)?.value?.let { handle <= it } == true

  private fun registerHandle(handle: Long, parent: Long) {
    if (handle <= 0 || seen(handle)) quicMismatch("Duplicate QUIC handle")
    val before = issuedHandles.lowerEntry(handle)
    val after = issuedHandles.higherEntry(handle)
    val start = if (before != null && before.value == handle - 1) before.key else handle
    val end = if (after != null && after.key - 1 == handle) {
      issuedHandles.remove(after.key)
      after.value
    } else handle
    issuedHandles[start] = end
    if (issuedHandles.size > 4096) {
      quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "QUIC engine handle history exceeded")
    }
    parents[handle] = parent
  }

  private fun dispatch(event: QuicEngineEvent) {
    if (event.request == 0L) {
      if (event.kind in setOf(QuicEventKind.ACCEPTED, QuicEventKind.STREAM)) {
        // An already retired object cannot be republished by a stale creation callback.
        if (seen(event.handle) && !parents.containsKey(event.handle)) return
        if (event.parent !in parents.keys) quicMismatch("Unknown parent of QUIC event")
        if (event.kind == QuicEventKind.ACCEPTED && !event.validTlsBody()) quicMismatch("Invalid ACCEPTED body")
        registerHandle(event.handle, event.parent)
      } else if (!parents.containsKey(event.handle)) {
        if (seen(event.handle)) return
        quicMismatch("Event for a handle that was never created")
      } else if (parents[event.handle] != event.parent) {
        quicMismatch("QUIC event parent mismatch")
      }
      if (!events.trySend(event).isSuccess) {
        quicFailure(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "QUIC event queue exhausted")
      }
      return
    }

    val command = pending[event.request] ?: quicMismatch("Unknown QUIC request completion")
    val creates = command.command.createsHandle()
    val parent = if (creates && event.kind == QuicEventKind.OK) command.target else command.parent
    event.checkTerminal(command.command, command.target, parent, creates)
    if (event.kind == QuicEventKind.OK && creates) {
      registerHandle(event.handle, parent)
      command.opened?.invoke(event)
    }
    if (event.kind == QuicEventKind.OK && command.command == QuicCommand.RELEASE) parents.remove(command.target)
    if (!pending.remove(event.request, command)) return
    finish(command)
    if (event.kind == QuicEventKind.FAIL) {
      command.reply.completeExceptionally(event.error())
    } else if (!command.reply.complete(event) && creates) {
      abandon(command, event.handle)
    }
  }

  private suspend fun poll() {
    try {
      while (!stopped.get()) {
        val bytes = port.nextEvent(200) ?: continue
        synchronized(engineLock) {
          if (!stopped.get()) dispatch(QuicEngineEvent.decode(bytes))
        }
      }
    } catch (error: Exception) {
      shutdown(error)
    }
  }

  override fun close() = shutdown(null)

  private fun shutdown(cause: Throwable?) {
    if (!stopped.compareAndSet(false, true)) return
    val error = cause ?: ExchangeException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC engine closed")
    val result = synchronized(engineLock) { runCatching { port.close() } }
    events.close(cause)
    pending.entries.forEach { (id, command) ->
      if (pending.remove(id, command)) {
        if (result.isSuccess) finish(command)
        command.reply.completeExceptionally(error)
      }
    }
    parents.clear()
    result.fold({ closed.complete(Unit) }, { closed.completeExceptionally(it) })
    io.cancel()
  }

  private fun abandon(command: Pending, handle: Long) {
    release(handle, TransportErrorCode.ERROR_CANCELLED.wireCode.toLong()) { command.abandoned?.invoke(handle) }
  }

  private fun finish(command: Pending) {
    command.retained?.close()
    command.permit.release()
  }

  private fun QuicCommand.createsHandle(): Boolean = when (this) {
    QuicCommand.NEW_ID, QuicCommand.RESERVE_LISTENER, QuicCommand.DIAL, QuicCommand.OPEN_BIDI -> true
    else -> false
  }

  private fun disconnected(): Nothing =
    quicFailure(TransportErrorCode.ERROR_CONNECTION_REFUSED, "QUIC engine closed")
}
