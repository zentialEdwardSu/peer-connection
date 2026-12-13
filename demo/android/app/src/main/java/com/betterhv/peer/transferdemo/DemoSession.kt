package com.betterhv.peer.transferdemo

import android.net.Uri
import android.os.SystemClock
import com.betterhv.peer.android.AndroidBleRole
import com.betterhv.peer.android.AndroidHandoffNetwork
import com.betterhv.peer.android.AndroidHandoffSession
import com.betterhv.peer.android.AndroidPeerEvent
import com.betterhv.peer.android.AndroidPipe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

internal data class ChatLine(val own: Boolean, val text: String, val bytes: Int)
internal enum class FilePhase { PREPARING, WAITING, ASKING, SENDING, RECEIVING, VERIFYING, CANCELLING }
internal data class FileUi(val id: String, val name: String, val size: Long, val bytes: Long, val phase: FilePhase)
internal data class SessionUi(
    val ready: Boolean = false,
    val connected: Boolean = true,
    val lines: List<ChatLine> = emptyList(),
    val file: FileUi? = null,
    val saved: ReceivedBook? = null,
    val notice: String? = null,
)

internal class DemoSession(
    private val handoff: AndroidHandoffSession,
    private val nonce: UInt,
    private val storage: BookStorage,
    private val foreground: () -> Boolean,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val gate = Mutex()
    private val normalCalls = Semaphore(4)
    private val controlCalls = Semaphore(4)
    private val outgoingCalls = Semaphore(3)
    private val closing = AtomicBoolean()
    private val closed = CompletableDeferred<Result<Unit>>()
    private val helloDone = CompletableDeferred<Unit>()
    private val activity = AtomicLong(SystemClock.elapsedRealtime())
    private val history = RecentTransactions(SystemClock::elapsedRealtime)
    private val state = MutableStateFlow(SessionUi())
    val ui = state.asStateFlow()
    private val central = handoff.info.role == AndroidBleRole.CENTRAL
    private val network = if (handoff.info.network == AndroidHandoffNetwork.LAN) "lan" else "p2p"
    private val local = "android"
    private var remote: String? = null
    private var file: FileWork? = null
    private var violations = 0

    private sealed class FileWork(val id: String) {
        lateinit var job: Job
        var pipe: AndroidPipe? = null
        var cancelled = false
        var offer: BookOffer? = null
        var accepted = false
        var announced = false
        var started = false
        var completed: BookOutcome? = null
        var progress = 0L
    }
    private class Sending(id: String) : FileWork(id)
    private class Receiving(book: BookOffer) : FileWork(book.id) {
        val approval = CompletableDeferred<Boolean>()
        val ticket = CompletableDeferred<AndroidPeerEvent.PipeRequest>()
        init { offer = book }
    }

    suspend fun start() {
        scope.launch { pump() }
        if (central) {
            val hello = DemoMessage.Hello(local, network, nonce.toString(16).padStart(8, '0'))
            val reply = request(hello)
            if (network != "lan" || reply.platform != "windows" || reply.network != network) throw DemoFailure(DemoError.MISMATCH)
            gate.withLock { ready(checkNotNull(reply.platform)) }
        }
        withTimeout(8_000) { helloDone.await() }
        if (central) scope.launch {
            while (isActive) {
                delay(10_000)
                if (SystemClock.elapsedRealtime() - activity.get() >= 10_000) {
                    runCatching { handoff.peer.notify(DemoProtocol.encode(DemoMessage.Idle)) }
                }
            }
        }
        scope.launch {
            while (isActive) {
                delay(1_000)
                if (gate.withLock { file == null && SystemClock.elapsedRealtime() - activity.get() >= 300_000 }) {
                    markDisconnected("连接因空闲结束")
                    break
                }
            }
        }
    }

    fun sendText(text: String) {
        if (!outgoingCalls.tryAcquire()) { notice("请稍候，消息正在发送"); return }
        scope.launch {
            try {
                check(state.value.ready && !closing.get())
                val message = DemoMessage.Text(DemoProtocol.newId(), text)
                request(message)
                gate.withLock { history.remember(message); addLine(true, text) }
            } catch (failure: CancellationException) {
                throw failure
            } catch (failure: Exception) {
                notice("文字未确认送达 · ${readable(transferError(failure))}")
            } finally {
                outgoingCalls.release()
            }
        }
    }

    fun sendBook(uri: Uri) = scope.launch {
        val work = Sending(DemoProtocol.newId())
        work.job = scope.launch(start = CoroutineStart.LAZY) { sendBook(work, uri) }
        if (gate.withLock { claim(work, FilePhase.PREPARING, "准备电子书", 0) }) work.job.start()
        else { work.job.cancel(); notice("已有文件任务") }
    }

    fun approve(id: String, allow: Boolean) = scope.launch {
        gate.withLock { (file as? Receiving)?.takeIf { it.id == id }?.approval?.complete(allow && foreground()) }
    }

    fun cancelFile() = scope.launch { cancelWork(notifyRemote = true) }

    suspend fun shutdown() {
        if (closing.compareAndSet(false, true)) {
            withContext(NonCancellable) {
                var failure: Throwable? = null
                try {
                    cancelWork(notifyRemote = true)
                    handoff.shutdown()
                } catch (problem: Throwable) {
                    failure = problem
                    handoff.close()
                } finally {
                    scope.cancel()
                    scope.coroutineContext[Job]?.join()
                    closed.complete(failure?.let { Result.failure(it) } ?: Result.success(Unit))
                }
            }
        }
        closed.await().getOrThrow()
    }

    private suspend fun pump() {
        try {
            while (currentCoroutineContext().isActive && !closing.get()) {
                when (val event = handoff.peer.nextEvent()) {
                    null -> Unit
                    AndroidPeerEvent.Disconnected -> break
                    is AndroidPeerEvent.Call -> dispatch(event)
                    is AndroidPeerEvent.PipeRequest -> routePipe(event)
                    is AndroidPeerEvent.Notification -> notification(event)
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // The service owns transport shutdown once the event pump ends.
        } finally {
            if (!closing.get()) markDisconnected("连接已中断，请检查对方收件箱")
        }
    }

    private suspend fun dispatch(call: AndroidPeerEvent.Call) {
        val message = try {
            DemoProtocol.decode(call.data)
        } catch (failure: DemoFailure) {
            reply(call, DemoReply(failure.requestId, failure.reason))
            violation()
            return
        }
        val slots = if (message is DemoMessage.Status || message is DemoMessage.Cancel) controlCalls else normalCalls
        if (!slots.tryAcquire()) { reply(call, DemoReply(message.id, DemoError.BUSY)); return }
        val worker = scope.launch(start = CoroutineStart.LAZY) {
            when (message) {
                is DemoMessage.Hello -> incomingHello(call, message)
                is DemoMessage.Text -> reply(call, gate.withLock { incomingText(message) })
                is DemoMessage.Offer -> receiveBook(call, message, checkNotNull(currentCoroutineContext()[Job]))
                is DemoMessage.Status -> reply(call, gate.withLock { status(message.id) })
                is DemoMessage.Cancel -> reply(call, remoteCancel(message.id))
                else -> { reply(call, DemoReply(message.id, DemoError.BAD_REQUEST)); violation() }
            }
        }
        worker.invokeOnCompletion { slots.release(); call.close() }
        worker.start()
    }

    private suspend fun incomingHello(call: AndroidPeerEvent.Call, hello: DemoMessage.Hello) {
        val reply = gate.withLock {
            val correctPeer = hello.platform == "kindle" || network == "p2p" && hello.platform == "windows"
            val correct = !central && correctPeer && hello.network == network && hello.seen == nonce.toString(16).padStart(8, '0') &&
                (remote == null || remote == hello.platform)
            if (!correct) DemoReply(error = DemoError.MISMATCH) else {
                ready(hello.platform)
                DemoReply(platform = local, network = network)
            }
        }
        reply(call, reply)
        if (reply.error != null) markDisconnected("应用协议或连接方向不匹配")
    }

    private fun incomingText(text: DemoMessage.Text): DemoReply {
        if (!state.value.ready || closing.get()) return DemoReply(text.id, DemoError.MISMATCH)
        history[text.id]?.let { seen ->
            return DemoReply(text.id, if (seen.fingerprint == RecentTransactions.fingerprint(text)) seen.reply else DemoError.CONFLICT)
        }
        if (file?.id == text.id) return DemoReply(text.id, DemoError.CONFLICT)
        addLine(false, text.body)
        history.remember(text)
        return DemoReply(text.id)
    }

    private suspend fun notification(event: AndroidPeerEvent.Notification) {
        val message = try { DemoProtocol.decode(event.data) } catch (_: DemoFailure) { violation(); return }
        when (message) {
            is DemoMessage.Progress -> gate.withLock {
                val work = (file as? Sending)?.takeIf { it.id == message.id && !it.cancelled } ?: return@withLock
                val offer = work.offer ?: return@withLock
                if (message.bytes > work.progress && message.bytes <= offer.size) {
                    work.progress = message.bytes
                    state.update { view -> view.copy(file = view.file?.copy(bytes = maxOf(view.file.bytes, message.bytes))) }
                }
            }
            DemoMessage.Idle -> if (central) violation()
            else -> violation()
        }
    }

    private suspend fun routePipe(event: AndroidPeerEvent.PipeRequest) {
        val id = DemoProtocol.pipeId(event.name)
        val routed = gate.withLock {
            val work = file as? Receiving
            work != null && work.id == id && work.accepted && !work.cancelled && work.ticket.complete(event)
        }
        if (!routed) event.close()
    }

    private fun ready(platform: String) {
        remote = platform
        state.update { it.copy(ready = true) }
        helloDone.complete(Unit)
    }

    private fun addLine(own: Boolean, body: String) {
        val line = ChatLine(own, body, DemoProtocol.utf8(body).size)
        state.update { current ->
            val items = (current.lines + line).takeLast(50).toMutableList()
            var bytes = items.sumOf(ChatLine::bytes)
            while (bytes > 131_072) bytes -= items.removeAt(0).bytes
            current.copy(lines = items, notice = null)
        }
        touch()
    }

    private fun claim(work: FileWork, phase: FilePhase, name: String, size: Long): Boolean {
        if (file != null || !state.value.ready || closing.get()) return false
        file = work
        state.update { it.copy(file = FileUi(work.id, name, size, 0, phase), notice = null) }
        touch()
        return true
    }

    private fun progress(work: FileWork, value: Long, phase: FilePhase) {
        state.update { view ->
            val current = view.file
            if (current?.id == work.id && current.phase != FilePhase.CANCELLING) {
                view.copy(file = current.copy(bytes = maxOf(current.bytes, value), phase = phase))
            } else view
        }
    }

    private fun notice(text: String) { state.update { it.copy(notice = text) } }
    private fun touch() { activity.set(SystemClock.elapsedRealtime()) }
    private fun markDisconnected(message: String) { state.update { it.copy(connected = false, notice = message) } }

    private suspend fun violation() = gate.withLock {
        if (++violations >= 3) markDisconnected("对端重复发送无效消息")
    }

    private suspend fun request(message: DemoMessage, timeout: Long = 5_000): DemoReply {
        val reply = DemoProtocol.decodeReply(handoff.peer.call(DemoProtocol.encode(message), timeout), message)
        reply.error?.let { throw DemoFailure(it) }
        return reply
    }

    private suspend fun reply(call: AndroidPeerEvent.Call, reply: DemoReply) {
        runCatching { call.reply(DemoProtocol.encodeReply(reply)) }
    }

    private fun status(id: String): DemoReply {
        val active = file as? Receiving
        val outcome = if (active?.id == id) active.completed ?: BookOutcome(
            if (state.value.file?.phase == FilePhase.VERIFYING) BookState.VERIFYING else BookState.RECEIVING,
        ) else history[id]?.file
        return if (outcome != null) DemoReply(id, outcome = outcome) else DemoReply(id, DemoError.UNKNOWN_ID)
    }

    private suspend fun remoteCancel(id: String): DemoReply {
        val work = gate.withLock { file?.takeIf { it.id == id } }
        if (work != null) cancelWork(notifyRemote = false, exact = work)
        return gate.withLock { status(id) }.let { result ->
            if (work is Sending && result.error == DemoError.UNKNOWN_ID) DemoReply(id, outcome = BookOutcome(BookState.CANCELLED)) else result
        }
    }

    private suspend fun cancelWork(notifyRemote: Boolean, exact: FileWork? = null) {
        val action = gate.withLock {
            val work = file?.takeIf { (exact == null || it === exact) && !it.cancelled && it.completed == null }
                ?: return
            work.cancelled = true
            if (work is Receiving) work.completed = BookOutcome(BookState.CANCELLED)
            state.update { it.copy(file = it.file?.copy(phase = FilePhase.CANCELLING)) }
            work to work.announced
        }
        val (work, announced) = action
        if (work.job !== currentCoroutineContext()[Job]) work.job.cancel()
        gate.withLock { work.pipe }?.close()
        if (notifyRemote && announced) {
            val outcome = runCatching { request(DemoMessage.Cancel(work.id)).outcome }.getOrNull()
            if (work is Sending) notice(when (outcome?.state) {
                BookState.SAVED -> if (savedMatches(outcome, work.offer)) "对方已保存" else "保存回执不匹配，请检查对方收件箱"
                BookState.CANCELLED -> "文件已取消"
                else -> "已停止发送，结果未知，请检查对方收件箱"
            })
        }
    }

    private fun savedMatches(outcome: BookOutcome, offer: BookOffer?): Boolean =
        offer != null && outcome.size == offer.size && outcome.sha256 == offer.sha256

    private suspend fun sendBook(work: Sending, uri: Uri) {
        var staged: StagedBook? = null
        var opened: AndroidPipe? = null
        var outcome: BookOutcome? = null
        try {
            withTimeout(900_000) {
                val source = storage.stage(uri).let { it.copy(offer = it.offer.copy(id = work.id)) }
                staged = source
                gate.withLock {
                    if (work.cancelled) throw DemoFailure(DemoError.CANCELLED)
                    work.offer = source.offer
                    work.announced = true
                    state.update { it.copy(file = FileUi(work.id, source.offer.name, source.offer.size, 0, FilePhase.WAITING)) }
                }
                request(DemoMessage.Offer(source.offer), 70_000)
                gate.withLock { work.accepted = true }
                val pipe = handoff.peer.openPipe(DemoProtocol.pipeName(work.id), 15_000)
                opened = pipe
                gate.withLock {
                    if (work.cancelled) throw DemoFailure(DemoError.CANCELLED)
                    work.pipe = pipe
                    work.started = true
                }
                val result = SessionFiles.send(pipe, source, { bytes -> progress(work, bytes, FilePhase.SENDING) }) {
                    request(DemoMessage.Status(work.id)).outcome
                }
                outcome = result.book
                val terminal = result.book
                notice(when (terminal?.state) {
                    BookState.SAVED -> when {
                        !savedMatches(terminal, source.offer) -> "保存回执不匹配，请检查对方收件箱"
                        result.reverseFinished -> "对方已保存 ${source.offer.name}"
                        else -> "对方已保存，连接收尾异常"
                    }
                    BookState.CANCELLED -> "对方已取消接收"
                    BookState.FAILED -> "对方未保存 · ${readable(checkNotNull(terminal.error))}"
                    else -> "结果未知，请检查对方收件箱"
                })
            }
        } catch (_: TimeoutCancellationException) {
            // The timeout can happen after a remote commit. The terminal reply controls the outcome.
            cancelWork(notifyRemote = true, exact = work)
            if (!work.announced) notice("文件准备超时")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            val error = transferError(failure)
            if (!work.cancelled) {
                if (work.accepted) {
                    val remote = runCatching { request(DemoMessage.Cancel(work.id)).outcome }.getOrNull()
                    outcome = remote
                    notice(when {
                        remote?.state == BookState.SAVED && savedMatches(remote, work.offer) -> "对方已保存，连接收尾异常"
                        remote?.state == BookState.CANCELLED -> "发送已停止 · ${readable(error)}"
                        else -> "传输未确认，请检查对方收件箱"
                    })
                } else notice("文件未发送 · ${readable(error)}")
            }
        } finally {
            withContext(NonCancellable) {
                opened?.close()
                staged?.file?.delete()
                gate.withLock {
                    val saved = outcome?.takeIf { it.state != BookState.SAVED || savedMatches(it, work.offer) }
                    work.offer?.let { history.remember(DemoMessage.Offer(it), saved) }
                    release(work)
                }
            }
        }
    }

    private suspend fun receiveBook(call: AndroidPeerEvent.Call, declaration: DemoMessage.Offer, worker: Job) {
        val offer = declaration.book
        val checked = runCatching {
            if (BookFormat.name(offer.name).kind != offer.kind) unsupported()
        }.exceptionOrNull()
        if (checked != null) { reply(call, DemoReply(offer.id, transferError(checked))); return }
        val work = Receiving(offer).also { it.job = worker; it.announced = true }
        val refusal = gate.withLock { admit(work, declaration) }
        if (refusal != null) { reply(call, DemoReply(offer.id, refusal)); return }

        var pending: PendingBook? = null
        var opened: AndroidPipe? = null
        var replied = false
        var refusalReason: DemoError? = null
        try {
            withTimeout(900_000) {
                val approval = withTimeoutOrNull(60_000) { work.approval.await() }
                if (approval != true) throw DemoFailure(if (approval == null) DemoError.EXPIRED else DemoError.REJECTED)
                val destination = storage.reserve(offer)
                pending = destination
                gate.withLock {
                    if (work.cancelled) throw DemoFailure(DemoError.CANCELLED)
                    work.accepted = true
                    progress(work, 0, FilePhase.WAITING)
                }
                replied = true
                call.reply(DemoProtocol.encodeReply(DemoReply(offer.id)))
                val pipeRequest = withTimeoutOrNull(15_000) { work.ticket.await() } ?: throw DemoFailure(DemoError.EXPIRED)
                val pipe = pipeRequest.accept()
                opened = pipe
                gate.withLock {
                    if (work.cancelled) throw DemoFailure(DemoError.CANCELLED)
                    work.pipe = pipe
                    work.started = true
                }
                val updates = Channel<Long>(Channel.CONFLATED)
                val reporter = scope.launch {
                    for (count in updates) runCatching {
                        handoff.peer.notify(DemoProtocol.encode(DemoMessage.Progress(offer.id, count)))
                    }
                }
                try {
                    var last = 0L
                    SessionFiles.receive(pipe, destination) { size ->
                        val now = SystemClock.elapsedRealtime()
                        if (now - last >= 500L || size == offer.size) {
                            progress(work, size, FilePhase.RECEIVING)
                            if (now - last >= 500L) { updates.trySend(size); last = now }
                        }
                    }
                } finally {
                    updates.close()
                    reporter.cancel()
                }
                progress(work, offer.size, FilePhase.VERIFYING)
                storage.preparePublication(destination)
                withContext(NonCancellable) {
                    gate.withLock {
                        if (work.cancelled || closing.get()) throw DemoFailure(DemoError.CANCELLED)
                        val received = storage.commit(destination)
                        work.completed = BookOutcome.saved(offer)
                        state.update { it.copy(saved = received, notice = "已保存 ${received.displayName}") }
                    }
                }
                pipe.finish(30_000)
            }
        } catch (_: TimeoutCancellationException) {
            refusalReason = DemoError.EXPIRED
        } catch (cancelled: CancellationException) {
            refusalReason = DemoError.CANCELLED
            throw cancelled
        } catch (failure: Exception) {
            refusalReason = transferError(failure)
        } finally {
            withContext(NonCancellable) {
                val reason = refusalReason ?: DemoError.IO
                val outcome = gate.withLock {
                    work.accepted = false
                    work.completed ?: (if (work.cancelled) BookOutcome(BookState.CANCELLED) else BookOutcome.failed(reason))
                        .also { work.completed = it }
                }
                if (!replied) reply(call, DemoReply(offer.id, reason))
                if (outcome.state != BookState.SAVED) {
                    pending?.let { runCatching { storage.discard(it) } }
                    if (!work.cancelled) {
                        opened?.let { runCatching { it.finish(5_000) } }
                        notice("文件未保存 · ${readable(reason)}")
                    } else notice("已取消接收")
                } else if (refusalReason != null) notice("已保存，连接收尾异常")
                opened?.close()
                if (work.ticket.isCompleted) runCatching { work.ticket.await().close() } else work.ticket.cancel()
                gate.withLock {
                    history.remember(declaration, outcome, if (replied) null else reason)
                    release(work)
                }
            }
        }
    }

    private fun admit(work: Receiving, declaration: DemoMessage.Offer): DemoError? {
        if (!state.value.ready || closing.get()) return DemoError.MISMATCH
        val id = declaration.book.id
        history[id]?.let { prior ->
            return if (prior.fingerprint != RecentTransactions.fingerprint(declaration)) DemoError.CONFLICT
            else prior.reply ?: DemoError.CONFLICT
        }
        val existing = file
        if (existing != null) {
            return if (existing.id == id && existing.offer != declaration.book) DemoError.CONFLICT else DemoError.BUSY
        }
        if (!foreground()) { notice("请回到应用接收文件"); return DemoError.REJECTED }
        check(claim(work, FilePhase.ASKING, declaration.book.name, declaration.book.size))
        return null
    }

    private fun release(work: FileWork) {
        if (file === work) {
            file = null
            state.update { it.copy(file = null) }
            touch()
        }
    }
}

internal fun readable(error: DemoError): String = when (error) {
    DemoError.UNSAFE_NAME -> "文件名不安全"
    DemoError.UNSUPPORTED_FILE_TYPE -> "仅支持有效的 PDF、EPUB、MOBI 6 和 AZW3"
    DemoError.TOO_LARGE -> "文件超过 100 MiB"
    DemoError.NO_SPACE -> "存储空间不足"
    DemoError.HASH, DemoError.LENGTH -> "文件校验未通过"
    DemoError.REJECTED -> "对方拒绝或暂时无法接收"
    DemoError.EXPIRED -> "请求已过期"
    DemoError.CANCELLED -> "操作已取消"
    DemoError.BUSY -> "对方正在处理文件"
    DemoError.MISMATCH, DemoError.VERSION, DemoError.BAD_REQUEST -> "应用协议不匹配"
    else -> "网络或存储操作失败"
}
