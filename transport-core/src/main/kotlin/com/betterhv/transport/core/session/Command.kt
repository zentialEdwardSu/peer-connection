package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.wire.WireCodec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.StateFlow
import java.util.concurrent.ConcurrentHashMap

interface Command<F : Any, Q, R> {
  val openingTag: Int
  suspend fun call(exchange: Exchange<F>, request: Q): R
  suspend fun serve(exchange: Exchange<F>, firstFrame: F, handler: suspend (Q) -> R)
}

interface Notification<F : Any, T> {
  val tag: Int
  fun encode(value: T): F
  fun decode(frame: F): T
}

data class PeerContext(
  val peerDeviceId: String,
  val sessionId: Long,
  val activeLinks: StateFlow<List<String>>,
  val scope: CoroutineScope,
)

class CommandRegistry<F : Any> {
  internal val commands = ConcurrentHashMap<Int, suspend (PeerContext, Exchange<F>, F) -> Unit>()
  internal val notifications = ConcurrentHashMap<Int, suspend (PeerContext, F) -> Unit>()

  internal val pipes = ConcurrentHashMap<String, suspend (PeerContext, DataPipe) -> Unit>()

  fun handlePipe(name: String, handler: suspend (PeerContext, DataPipe) -> Unit) {
    require(PipeCodec.validName(name)) { "Invalid pipe name" }
    require(pipes.putIfAbsent(name, handler) == null) { "Pipe $name is already registered" }
  }

  fun <Q, R> register(command: Command<F, Q, R>, handler: suspend (PeerContext, Q) -> R) {
    val previous = commands.putIfAbsent(command.openingTag) { peer, exchange, first ->
      command.serve(exchange, first) { handler(peer, it) }
    }
    require(previous == null) { "Command tag ${command.openingTag} is already registered" }
  }

  fun <T> subscribe(notification: Notification<F, T>, handler: suspend (PeerContext, T) -> Unit) {
    val previous = notifications.putIfAbsent(notification.tag) { peer, frame ->
      handler(peer, notification.decode(frame))
    }
    require(previous == null) { "Notification tag ${notification.tag} is already registered" }
  }
}

class CommandRouter<F : Any>(
  private val codec: WireCodec<F>,
  private val registry: CommandRegistry<F>,
  private val peer: () -> PeerContext,
) : ExchangeResponder<F> {
  override suspend fun serve(exchange: Exchange<F>, first: F) {
    if (codec.isPing(first)) {
      exchange.send(first)
      return
    }
    val tag = codec.tagOf(first)
    val command = registry.commands[tag]
    if (command == null) {
      exchange.fail(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Unsupported command tag $tag")
    } else {
      command(peer(), exchange, first)
    }
  }

  suspend fun onNotification(frame: F) {
    registry.notifications[codec.tagOf(frame)]?.invoke(peer(), frame)
  }
}

fun <F : Any, Q, R> unaryCommand(
  openingTag: Int,
  encodeRequest: (Q) -> F,
  decodeRequest: (F) -> Q,
  encodeResponse: (R) -> F,
  decodeResponse: (F) -> R,
  timeoutMillis: Long = Exchange.DEFAULT_TIMEOUT_MILLIS,
): Command<F, Q, R> = object : Command<F, Q, R> {
  override val openingTag: Int = openingTag

  override suspend fun call(exchange: Exchange<F>, request: Q): R =
    decodeResponse(exchange.request(encodeRequest(request), timeoutMillis))

  override suspend fun serve(exchange: Exchange<F>, firstFrame: F, handler: suspend (Q) -> R) {
    exchange.send(encodeResponse(handler(decodeRequest(firstFrame))))
  }
}
