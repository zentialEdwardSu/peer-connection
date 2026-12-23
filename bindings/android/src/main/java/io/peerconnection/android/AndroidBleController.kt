package io.peerconnection.android

import android.content.Context
import android.os.SystemClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.util.UUID

internal class BleUnavailableException(message: String) : BleLinkException(message)

internal class AndroidBleController(
  private val context: Context,
  private val scope: CoroutineScope,
  private val unsubscribeOnDisconnect: Boolean = false,
  private val awaitRadioStop: Boolean = false,
) : AutoCloseable {
  private class Link(val id: Long) {
    var client: BleProtocolClient? = null
    var job: Job? = null
  }

  private class Session(
    val handle: Long,
    val generation: Long,
    val role: AndroidBleRole,
    val candidates: BleCandidateCache,
    val dynamic: Boolean,
  ) {
    var job: Job? = null
    var server: BleSenderPeripheral? = null
    var scanStopFailure: Throwable? = null
    var linkCloseFailure: Throwable? = null
    var connecting = false
    var retired = false
    val released = CompletableDeferred<Result<Unit>>()
    val links = mutableMapOf<Long, Link>()
  }

  private val lock = Any()
  private val scanner = BleReceiverScanner(context)
  private var nextId = 0L
  private val sessions = mutableMapOf<AndroidBleRole, Session>()
  private var closed = false

  private fun allocate(): Long = Math.incrementExact(nextId).also { nextId = it }

  fun start(handle: Long, generation: Long, role: AndroidBleRole, hint: ByteArray?, dynamic: Boolean = false) {
    val service = if (dynamic && role == AndroidBleRole.PERIPHERAL) DynamicBleHint.uuid(checkNotNull(hint).copyOfRange(0, 10)) else null
    val advertisedData = if (service != null) hint?.drop(10)?.toByteArray()?.takeIf { it.isNotEmpty() } else hint
    val session = synchronized(lock) {
      check(!closed && role !in sessions && (sessions.isEmpty() || dynamic && sessions.values.all { it.dynamic })) {
        "BLE generation is already active"
      }
      Session(handle, generation, role, BleCandidateCache(::allocate, SystemClock::elapsedRealtime), dynamic)
        .also { sessions[role] = it }
    }
    val job = scope.launch(start = CoroutineStart.LAZY) {
      try {
        when (role) {
          AndroidBleRole.CENTRAL -> scan(session)
          AndroidBleRole.PERIPHERAL -> advertise(session, advertisedData, service)
        }
      } catch (failure: TimeoutCancellationException) {
        fail(session, failure)
      } catch (cancelled: CancellationException) {
        throw cancelled
      } catch (failure: Exception) {
        fail(session, failure)
      }
    }
    synchronized(lock) {
      if (isActive(session)) {
        session.job = job
        job.start()
      } else {
        job.cancel()
      }
    }
  }

  private suspend fun scan(session: Session) {
    // Android throttles scan starts across SDK instances in the same app.
    while (true) {
      if (!synchronized(lock) { isActive(session) }) return
      val wait = synchronized(scanGate) {
        val now = SystemClock.elapsedRealtime()
        val remaining = nextScanStart - now
        if (remaining <= 0) nextScanStart = now + SCAN_SPACING_MS
        remaining
      }
      if (wait <= 0) break
      delay(wait)
    }
    scanner.scan(
      dynamic = session.dynamic,
      onStarted = { synchronized(lock) { emit(session, STARTED) } },
      onPeer = { peer, service ->
        synchronized(lock) {
          if (isActive(session) && (!session.dynamic || !session.connecting)) session.candidates.update(peer, service)?.let { entry ->
            emit(session, CANDIDATE, id = entry.id, data = entry.peer.serviceData, extra = entry.peer.manufacturerData,
              value = entry.peer.rssi ?: MISSING_RSSI,
              flag = entry.peer.connectable?.let { if (it) 1 else 0 } ?: -1)
          }
        }
      },
      onStopFailure = { session.scanStopFailure = it },
    )
  }

  private suspend fun advertise(session: Session, hint: ByteArray?, service: UUID?) {
    val server = BleSenderPeripheral(context, hint, object : ControlPeripheralListener {
      override fun onSubscribed(peer: String, mtu: Int): Long = synchronized(lock) {
        if (!isActive(session) || session.dynamic && session.links.isNotEmpty()) return 0
        val id = allocate()
        session.links[id] = Link(id)
        emit(session, READY, id, value = mtu)
        id
      }

      override fun onRecord(link: Long, record: ByteArray) {
        synchronized(lock) {
          if (session.links.containsKey(link)) emit(session, RECORD, link, record)
        }
      }

      override fun onMtu(link: Long, mtu: Int) {
        synchronized(lock) {
          if (session.links.containsKey(link)) emit(session, MTU, link, value = mtu)
        }
      }

      override fun onDisconnected(link: Long) {
        synchronized(lock) {
          if (session.links.remove(link) != null) emit(session, CLOSED, link)
        }
      }

      override fun onFailure(failure: Exception) {
        fail(session, failure)
      }
    }, service?.let { BleProfileConfig(serviceUuid = it) } ?: BleProfileConfig())
    synchronized(lock) {
      if (!isActive(session)) return
      session.server = server
    }
    server.start { withHint -> synchronized(lock) {
      emit(session, STARTED, flag = if (withHint) 0 else 1)
    } }
  }

  fun connect(generation: Long, candidate: Long, hint: ByteArray? = null) {
    synchronized(lock) {
      val session = requireSession(generation)
      check(session.role == AndroidBleRole.CENTRAL)
      check(!session.connecting && session.links.isEmpty()) { "A Central link already exists" }
      check(session.dynamic == (hint != null)) { "BLE candidate belongs to a different discovery mode" }
      val selection = requireNotNull(session.candidates.selection(candidate, hint?.let(DynamicBleHint::uuid))) {
        "BLE candidate is stale or not connectable"
      }
      val profile = selection.service?.let { BleProfileConfig(serviceUuid = it) } ?: BleProfileConfig()
      val link = Link(allocate())
      session.links[link.id] = link
      session.connecting = true
      link.job = scope.launch {
        var client: BleProtocolClient? = null
        try {
          if (session.dynamic) {
            session.job?.cancelAndJoin()
            session.scanStopFailure?.let { throw BleLinkException("BLE scanner stop failed", it) }
          }
          client = BleProtocolClient.connect(context, selection.peer.address, profile = profile)
          val connected = client
          synchronized(lock) {
            if (!isActive(session) || session.links[link.id] !== link) return@launch
            link.client = connected
            session.connecting = false
            val initialMtu = connected.observeMtu { mtu ->
              synchronized(lock) {
                if (session.links[link.id] === link) emit(session, MTU, link.id, value = mtu)
              }
            }
            emit(session, READY, link.id, value = initialMtu)
          }
          while (true) {
            val bytes = connected.receive() ?: break
            synchronized(lock) {
              if (session.links[link.id] === link) emit(session, RECORD, link.id, bytes)
            }
          }
        } catch (failure: TimeoutCancellationException) {
          failLink(session, link, failure)
        } catch (cancelled: CancellationException) {
          throw cancelled
        } catch (failure: Exception) {
          if (failure is GattCloseException) synchronized(lock) { session.linkCloseFailure = failure }
          failLink(session, link, failure)
        } finally {
          client?.close()
          if (session.dynamic && client != null) withContext(NonCancellable) {
            runCatching { client.awaitGattClose() }.onFailure { failure ->
              synchronized(lock) { session.linkCloseFailure = failure }
            }
          }
          finishLink(session, link)
        }
      }
    }
  }

  fun write(generation: Long, id: Long, record: ByteArray) {
    val (session, link) = synchronized(lock) {
      val session = requireSession(generation)
      val link = requireNotNull(session.links[id]) { "BLE link is closed" }
      check(session.role == AndroidBleRole.PERIPHERAL || link.client != null) { "BLE link is not ready" }
      session to link
    }
    try {
      runBlocking {
        when (session.role) {
          AndroidBleRole.PERIPHERAL -> checkNotNull(session.server).notify(id, record)
          AndroidBleRole.CENTRAL -> checkNotNull(link.client).send(record)
        }
      }
    } catch (invalid: IllegalArgumentException) {
      throw invalid
    } catch (failure: Exception) {
      synchronized(lock) {
        if (session.links[id] === link) emit(session, FAILED, id, value = failureCode(failure))
      }
      runCatching { disconnect(generation, id) }
      throw failure
    }
  }

  fun disconnect(generation: Long, id: Long) {
    val (session, link) = synchronized(lock) {
      val session = requireSession(generation)
      val link = requireNotNull(session.links[id]) { "BLE link is closed" }
      session to link
    }
    if (session.role == AndroidBleRole.PERIPHERAL) {
      session.server?.disconnect(id)
    } else {
      val unsubscribe = runCatching {
        if (unsubscribeOnDisconnect || session.dynamic) runBlocking { link.client?.unsubscribe() }
      }
      try {
        finishLink(session, link)
        link.job?.cancel()
        link.client?.close()
        if (awaitRadioStop) runBlocking {
          link.job?.join()
          link.client?.awaitGattClose()
        }
      } finally {
        if (session.dynamic) unsubscribe.getOrThrow()
      }
    }
  }

  private fun failLink(session: Session, link: Link, failure: Exception) {
    synchronized(lock) {
      if (session.links[link.id] === link) emit(session, FAILED, link.id, value = failureCode(failure))
    }
  }

  private fun finishLink(session: Session, link: Link) {
    synchronized(lock) {
      if (session.links.remove(link.id) === link) {
        session.connecting = false
        if (link.client != null) emit(session, CLOSED, link.id)
      }
    }
  }

  fun stop(generation: Long) {
    val session = synchronized(lock) {
      sessions.values.firstOrNull { it.generation == generation }?.also(::detach)
    }
    if (awaitRadioStop && session == null) throw BleLinkException("BLE generation stopped without confirmation")
    if (session != null) {
      try {
        runBlocking { session.released.await().getOrThrow() }
      } finally {
        synchronized(lock) { sessions.remove(session.role, session) }
      }
    }
  }

  override fun close() {
    synchronized(lock) {
      closed = true
      sessions.values.forEach(::detach)
      sessions.clear()
    }
  }

  private fun requireSession(generation: Long): Session =
    checkNotNull(sessions.values.firstOrNull { it.generation == generation && !it.retired }) { "BLE generation is stale" }

  private fun isActive(session: Session): Boolean = sessions[session.role] === session && !session.retired

  private fun fail(session: Session, failure: Exception) {
    synchronized(lock) {
      if (!isActive(session)) return
      emit(session, FAILED, value = failureCode(failure))
      detach(session)
    }
  }

  // Takes no Android locks synchronously from a GATT/advertising callback.
  private fun detach(session: Session) {
    if (session.retired) return
    session.retired = true
    scope.launch(Dispatchers.IO + NonCancellable) {
      session.released.complete(runCatching { release(session) })
      if (!awaitRadioStop) synchronized(lock) { sessions.remove(session.role, session) }
    }
  }

  private suspend fun release(session: Session) {
    session.job?.cancel()
    val links = synchronized(lock) { session.links.values.toList().also { session.links.clear() } }
    for (link in links) {
      link.job?.cancel()
      link.client?.close()
    }
    if (awaitRadioStop) {
      val advertising = runCatching { session.server?.stop() }
      session.job?.join()
      for (link in links) link.job?.join()
      for (link in links) link.client?.awaitGattClose()
      session.scanStopFailure?.let { throw BleLinkException("BLE scanner stop failed", it) }
      synchronized(lock) { session.linkCloseFailure }?.let { throw BleLinkException("BLE GATT client close failed", it) }
      advertising.getOrThrow()
    } else {
      session.server?.close()
    }
  }

  // All callbacks are serialized by the controller lock and invalidated by session identity.
  private fun emit(session: Session, kind: Int, id: Long = 0, data: ByteArray? = null,
    extra: ByteArray? = null, value: Int = 0, flag: Int = 0) {
    if (isActive(session) && !NativeBridge.bleEvent(session.handle, session.generation, kind, id,
        data, extra, value, flag)) detach(session)
  }

  private fun failureCode(failure: Exception): Int = when (failure) {
    is BleUnsupportedException -> 0
    is SecurityException -> 1
    is BleUnavailableException -> 2
    is BleOverflowException -> 3
    is GattCloseException -> if (failure.cause is SecurityException) 1 else 4
    is GattStatusException -> if (failure.status == 5 || failure.status == 8 || failure.status == 15) 1 else 4
    else -> 4
  }

  private companion object {
    val scanGate = Any()
    var nextScanStart = 0L
    const val SCAN_SPACING_MS = 6_500L
    const val MISSING_RSSI = Int.MIN_VALUE
    const val STARTED = 0
    const val CANDIDATE = 1
    const val READY = 2
    const val MTU = 3
    const val RECORD = 4
    const val CLOSED = 5
    const val FAILED = 6
  }
}
