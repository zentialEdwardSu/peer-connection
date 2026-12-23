package io.peerconnection.transferdemo

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import io.peerconnection.android.AndroidDiscoveryOptions
import io.peerconnection.android.AndroidNearbyPairing
import io.peerconnection.android.AndroidPeer
import io.peerconnection.android.AndroidPeerSdk
import io.peerconnection.android.AndroidWifiRole
import io.peerconnection.android.WirelessApproval
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.takeWhile
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

/** Service-scoped UI model. Activities only observe and dispatch actions. */
internal class TransferViewModel(context: Context, private val onIdle: () -> Unit) {
    private val app = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val lock = Mutex()
    private val state = MutableStateFlow<DemoScreen>(DemoScreen.Discovery())
    val ui = state.asStateFlow()
    private val storage = BookStorage(app)
    val history = TransferHistory(app)
    private val aliases = DeviceAliases(app)
    private val preferences = app.getSharedPreferences("demo-settings", Context.MODE_PRIVATE)
    private val directory = File(app.noBackupFilesDir, "peer-demo-v1")
    private val recovery = scope.launch { storage.recover() }
    private var operations: Channel<DiscoveryAction>? = null
    private var workflow: Job? = null
    private var background: Job? = null
    private var sdk: AndroidPeerSdk? = null
    private var session: DemoSession? = null
    private var submittedPin: CompletableDeferred<ByteArray?>? = null
    private var displayPin: ByteArray? = null
    private var wirelessApproval: CompletableDeferred<Boolean>? = null
    private var pairedRows: List<PairedRow> = emptyList()
    private var epoch = 0L
    private var cleanupIssue: String? = null
    @Volatile private var visible = false
    private var closed = false

    init {
        scope.launch {
            runCatching { pairedDevices() }.onSuccess { rows ->
                pairedRows = rows
                (state.value as? DemoScreen.Discovery)?.let { state.value = it.copy(paired = rows) }
            }
        }
    }

    fun begin() {
        scope.launch {
            lock.withLock {
                if (closed) return@withLock
                val token = ++epoch
                workflow?.cancelAndJoin()
                val cleanup = cleanupIssue
                cleanupIssue = null
                if (cleanup != null) {
                    state.value = DemoScreen.Discovery(paired = pairedRows, notice = cleanup)
                    onIdle()
                    return@withLock
                }
                state.value = DemoScreen.Discovery(paired = pairedRows, running = true)
                workflow = scope.launch(start = CoroutineStart.LAZY) { runNetwork(token) }
                workflow?.start()
            }
        }
    }

    fun discovery(action: DiscoveryAction) { operations?.trySend(action) }
    fun sendFiles(uris: List<Uri>) { session?.sendFiles(uris) }
    fun decideBook(id: String, accept: Boolean) { session?.approve(id, accept) }
    fun cancelBook() { session?.cancelFile() }

    fun displayCode(): ByteArray? = displayPin?.copyOf()

    fun submitCode(digits: ByteArray) {
        val waiter = submittedPin
        if (digits.size != 6 || digits.any { it.toInt() !in 48..57 } || waiter == null || !waiter.complete(digits)) {
            digits.fill(0)
            return
        }
        verifyStage("正在核对配对码", PinMode.NONE)
    }

    fun approveWireless(allow: Boolean) { wirelessApproval?.complete(allow && visible && DemoPermissions.mayHostGroup(app)) }

    fun visible(value: Boolean, openingDocument: Boolean = false) {
        visible = value
        background?.cancel()
        if (value) {
            checkPermissions()
            return
        }
        background = scope.launch {
            delay(450)
            if (visible) return@launch
            when (val current = state.value) {
                is DemoScreen.Discovery -> if (current.running) disconnect("发现已暂停")
                is DemoScreen.Verifying -> disconnect("已取消未完成的验证")
                is DemoScreen.Live -> Unit
            }
        }
    }

    fun checkPermissions() {
        val current = state.value
        // The SDK tracks the selected path and permitted fallback paths itself.
        // Losing a discovery capability is not permission to force another route.
        if (current is DemoScreen.Discovery && current.running && !DemoPermissions.canDiscover(app))
            disconnect("请检查连接权限")
    }

    fun disconnect(notice: String = "连接已结束") = scope.launch {
        lock.withLock {
            ++epoch
            workflow?.cancelAndJoin()
            workflow = null
            pairedRows = runCatching { useIdentity { aliases.rows(it.pairedPeers()) } }.getOrDefault(pairedRows)
            state.value = DemoScreen.Discovery(paired = pairedRows, notice = cleanupIssue ?: notice)
            cleanupIssue = null
            onIdle()
        }
    }

    suspend fun pairedDevices(): List<PairedRow> = lock.withLock {
        val existing = sdk
        if (existing != null) aliases.rows(existing.pairedPeers()) else useIdentity { aliases.rows(it.pairedPeers()) }
    }

    fun renamePeer(id: String, alias: String) {
        aliases.rename(id, alias)
        scope.launch {
            pairedRows = runCatching { pairedDevices() }.getOrDefault(pairedRows)
            (state.value as? DemoScreen.Discovery)?.let { state.value = it.copy(paired = pairedRows) }
        }
    }
    fun autoReceive(id: String) = preferences.getBoolean("auto-receive:$id", false)
    fun setAutoReceive(id: String, enabled: Boolean) { preferences.edit().putBoolean("auto-receive:$id", enabled).apply() }

    suspend fun forgetPeer(id: String): Boolean = lock.withLock {
        ++epoch
        workflow?.cancelAndJoin()
        workflow = null
        try {
            useIdentity { it.revoke(peerBytes(id)) }.also { aliases.forget(id); setAutoReceive(id, false) }
        } finally {
            pairedRows = runCatching { useIdentity { aliases.rows(it.pairedPeers()) } }.getOrDefault(pairedRows)
            state.value = DemoScreen.Discovery(paired = pairedRows, notice = "配对记录已更新")
            onIdle()
        }
    }

    fun export(book: ReceivedBook, destination: Uri) = scope.launch {
        val message = try {
            storage.export(book, destination)
            "副本已保存"
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            "无法另存 · ${readable(transferError(failure))}"
        }
        warn(message)
    }

    suspend fun shutdown() {
        lock.withLock {
            if (closed) return
            closed = true
            ++epoch
            workflow?.cancelAndJoin()
            workflow = null
            clearSecrets()
        }
        scope.cancel()
    }

    private suspend fun runNetwork(token: Long) {
        var owner: AndroidPeerSdk? = null
        var authenticated: AndroidPeer? = null
        var notice: String? = null
        try {
            recovery.join()
            val lan = DemoPermissions.lanAddress(app)
            val ble = DemoPermissions.canBle(app)
            val direct = DemoPermissions.mayHostGroup(app)
            if (lan == null && !direct) {
                notice = "请检查连接权限"
                return
            }
            val roles = if (direct) setOf(AndroidWifiRole.GROUP_OWNER, AndroidWifiRole.GROUP_CLIENT) else emptySet()
            val peerSdk = AndroidPeerSdk.open(app, directory = directory, verifiedWifiRoles = roles,
                consent = { approval -> confirmWireless(token, approval) })
            owner = peerSdk
            sdk = peerSdk
            pairedRows = aliases.rows(peerSdk.pairedPeers())
            val actions = Channel<DiscoveryAction>(16)
            operations = actions
            val live = DiscoveryWorkflow(aliases, pairedRows, actions) { screen ->
                state.value = screen.copy(paired = pairedRows)
            }.connect(peerSdk, AndroidDiscoveryOptions(ble = ble, udp = lan != null), lan,
                AndroidNearbyPairing(::enterPin) { code -> showPin(code) }) { title, paired ->
                operations = null
                actions.close()
                state.value = DemoScreen.Verifying(title, if (paired) "正在连接" else "正在配对")
            }
            authenticated = live
            clearSecrets()
            val identity = live.peerId()
            val title = aliases.alias(identity) ?: "设备 ${identity.toHex().take(8).uppercase()}"
            val business = DemoSession(live, storage, history, title, { autoReceive(identity.toHex()) }) { visible }
            session = business
            business.start()
            pairedRows = aliases.rows(peerSdk.pairedPeers())
            business.ui.takeWhile { update ->
                state.value = DemoScreen.Live(title, update)
                if (!update.connected) notice = update.notice
                update.connected
            }.collect { }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            notice = when (failure) {
                is DemoFailure -> readable(failure.reason)
                is io.peerconnection.android.AndroidPeerException.UntrustedPeer -> "设备身份验证失败，请核对配对记录"
                else -> "连接未完成，请重试"
            }
        } finally {
            withContext(NonCancellable) {
                operations?.close()
                operations = null
                clearSecrets()
                val business = session
                val result = runCatching { if (business != null) business.shutdown() else authenticated?.close() }
                if (result.isFailure) {
                    notice = "连接清理未确认"
                    cleanupIssue = notice
                }
                withContext(Dispatchers.IO) { owner?.close() }
                session = null
                sdk = null
                if (token == epoch) {
                    state.value = DemoScreen.Discovery(paired = pairedRows, notice = notice)
                    onIdle()
                }
            }
        }
    }

    private suspend fun confirmWireless(token: Long, approval: WirelessApproval): Boolean {
        val current = state.value as? DemoScreen.Verifying ?: return false
        if (token != epoch || !visible ||
            approval.role !in setOf(AndroidWifiRole.GROUP_OWNER, AndroidWifiRole.GROUP_CLIENT) ||
            !DemoPermissions.mayHostGroup(app) || wirelessApproval != null) return false
        val answer = CompletableDeferred<Boolean>()
        wirelessApproval = answer
        state.value = current.copy(needsWirelessApproval = true)
        return try {
            withTimeoutOrNull(30_000) { answer.await() } == true && token == epoch && visible && DemoPermissions.mayHostGroup(app)
        } finally {
            wirelessApproval = null
            (state.value as? DemoScreen.Verifying)?.let { state.value = it.copy(needsWirelessApproval = false) }
        }
    }

    private suspend fun enterPin(): ByteArray? {
        if (!visible) return null
        val answer = CompletableDeferred<ByteArray?>()
        submittedPin = answer
        verifyStage("输入对方显示的六位配对码", PinMode.ENTER)
        return try { answer.await() } finally { submittedPin = null }
    }

    private fun showPin(code: ByteArray): Boolean {
        if (!visible) return false
        clearPin()
        displayPin = code.copyOf()
        verifyStage("将此码输入对方设备", PinMode.DISPLAY)
        return true
    }

    private fun verifyStage(stage: String, pin: PinMode = PinMode.NONE) {
        (state.value as? DemoScreen.Verifying)?.let {
            state.value = it.copy(stage = stage, pin = pin,
                pinUntil = if (pin == PinMode.NONE) 0 else SystemClock.elapsedRealtime() + 60_000)
        }
    }

    private fun clearPin() {
        submittedPin?.complete(null)
        submittedPin = null
        displayPin?.fill(0)
        displayPin = null
    }

    private fun clearSecrets() {
        clearPin()
        wirelessApproval?.complete(false)
        wirelessApproval = null
    }

    private suspend fun <T> useIdentity(action: suspend (AndroidPeerSdk) -> T): T {
        val identity = AndroidPeerSdk.open(app, directory = directory)
        return try { action(identity) } finally { withContext(Dispatchers.IO + NonCancellable) { identity.close() } }
    }

    private fun warn(message: String) { state.update { current ->
        when (current) {
            is DemoScreen.Discovery -> current.copy(notice = message)
            is DemoScreen.Live -> current.copy(session = current.session.copy(notice = message))
            is DemoScreen.Verifying -> current
        }
    } }
}
