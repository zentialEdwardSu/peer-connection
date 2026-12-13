package com.betterhv.peer.android

import java.net.SocketTimeoutException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resumeWithException

internal class AndroidHandoffEnvironment(private val platform: AndroidPlatform, private val routes: AndroidHandoffRoutes) {
  private val lifecycle = Any()
  private var closing = false
  private var activeSession: Pair<Long, AndroidHandoffSession>? = null

  suspend fun shutdown() {
    val session = synchronized(lifecycle) {
      closing = true
      activeSession?.second
    }
    session?.shutdown()
  }

  @OptIn(ExperimentalCoroutinesApi::class)
  suspend fun establish(owner: Long, request: AndroidHandoffRequest, onStage: suspend (AndroidHandoffStage) -> Unit): AndroidHandoffSession {
    synchronized(lifecycle) { check(!closing) { "Android SDK is closing" } }
    var delivered: AndroidHandoffSession? = null
    return try {
      withTimeoutOrNull(request.timeoutMillis) {
        coroutineScope { runAttempt(owner, request, onStage).also { delivered = it } }
      } ?: throw SocketTimeoutException("Android handoff timed out")
    } catch (failure: Throwable) {
      delivered?.close()
      throw failure
    }
  }

  @OptIn(ExperimentalCoroutinesApi::class)
  private suspend fun CoroutineScope.runAttempt(owner: Long, request: AndroidHandoffRequest,
    onStage: suspend (AndroidHandoffStage) -> Unit): AndroidHandoffSession {
      var attempt = 0L
      try {
        withContext(Dispatchers.IO) { attempt = request.selection.schedule(owner, request.timeoutMillis) }
      } catch (failure: Throwable) {
        if (attempt != 0L) NativeBridge.close(attempt)
        throw failure
      }

      val stages = Channel<AndroidHandoffStage>(Channel.BUFFERED)
      launch { for (stage in stages) onStage(stage) }
      val callbacks = NativeHandoffCallbacks(
        onStage = { stage -> stages.trySend(AndroidHandoffStage.entries[stage]) },
        onInvitation = { display, timeout ->
          launch { answerInvitation(attempt, request.authentication, display, timeout) }
            .invokeOnCompletion { display?.fill(0) }
        },
      )
      return suspendCancellableCoroutine { continuation ->
        continuation.invokeOnCancellation { NativeBridge.cancelHandoff(attempt) }
        CoroutineScope(Dispatchers.IO).launch {
          var route: AndroidHandoffRoutes.Route? = null
          var native: NativeHandoffResult? = null
          try {
            val network = request.selection.hint.network
            val activeRoute = routes.open(network, request.lanSource) { NativeBridge.cancelHandoff(attempt) }
            route = activeRoute
            val lan = activeRoute.lan
            val authentication = request.authentication
            val mode = when (authentication) {
              is AndroidHandoffAuthentication.Pair -> 0
              is AndroidHandoffAuthentication.Resume -> 1
              is AndroidHandoffAuthentication.Incoming -> if (authentication.displayInvitation == null) 2 else 3
            }
            val result = NativeBridge.establishHandoff(attempt, mode, (authentication as? AndroidHandoffAuthentication.Resume)?.expected,
              lan?.source?.address, lan?.prefix ?: 0, lan?.index ?: 0, lan?.network?.networkHandle ?: 0,
              if (request.selection.role == AndroidBleRole.CENTRAL) -1 else request.listenPort ?: 0, callbacks)
            native = result
            check(activeRoute.uplink?.preserved() != false) { "Original Wi-Fi or default network changed" }
            val session = AndroidHandoffSession(result, request.selection.hint.nonce) { finish(attempt, result.handle, activeRoute) }
            synchronized(lifecycle) {
              check(!closing) { "Android SDK is closing" }
              activeSession = attempt to session
            }
            continuation.resume(session) { _, value, _ -> value.close() }
          } catch (failure: Throwable) {
            runCatching { finish(attempt, native?.handle, route) }.exceptionOrNull()?.let(failure::addSuppressed)
            continuation.resumeWithException(failure)
          } finally {
            stages.close()
          }
        }
      }
    }

  private suspend fun answerInvitation(attempt: Long, authentication: AndroidHandoffAuthentication,
    display: ByteArray?, timeout: Long) {
    var input: ByteArray? = null
    try {
      val allowed = withTimeout(timeout) {
        when (authentication) {
          is AndroidHandoffAuthentication.Pair -> {
            check(display == null)
            input = authentication.invitation()
            input != null
          }
          is AndroidHandoffAuthentication.Incoming -> checkNotNull(authentication.displayInvitation)(checkNotNull(display))
          is AndroidHandoffAuthentication.Resume -> false
        }
      }
      NativeBridge.provideHandoffInvitation(attempt, allowed, input)
    } catch (failure: Exception) {
      NativeBridge.provideHandoffInvitation(attempt, false, null)
    } finally {
      input?.fill(0)
      display?.fill(0)
    }
  }

  private suspend fun finish(attempt: Long, session: Long?, route: AndroidHandoffRoutes.Route?) {
    try {
      val native = runCatching { session?.let(NativeBridge::shutdownHandoff) }
      if (route?.uplink != null) {
        withTimeout(10_000) { platform.awaitWirelessIdle() }
        check(route.uplink.preserved()) { "Original Wi-Fi or default network changed during handoff" }
      }
      native.getOrThrow()
    } finally {
      try {
        route?.let(routes::release)
      } finally {
        try {
          NativeBridge.close(attempt)
        } finally {
          synchronized(lifecycle) {
            if (activeSession?.first == attempt) activeSession = null
          }
        }
      }
    }
  }
}

internal class NativeHandoffCallbacks(
  private val onStage: (Int) -> Unit,
  private val onInvitation: (ByteArray?, Long) -> Unit,
) {
  fun stage(value: Int) = onStage(value)
  fun invitation(code: ByteArray?, timeout: Long) = onInvitation(code, timeout)
}
