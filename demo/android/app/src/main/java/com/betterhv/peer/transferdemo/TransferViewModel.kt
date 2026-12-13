package com.betterhv.peer.transferdemo

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import com.betterhv.peer.android.AndroidBleRole
import com.betterhv.peer.android.AndroidHandoffAuthentication
import com.betterhv.peer.android.AndroidHandoffNetwork
import com.betterhv.peer.android.AndroidHandoffRequest
import com.betterhv.peer.android.AndroidHandoffSession
import com.betterhv.peer.android.AndroidHandoffStage
import com.betterhv.peer.android.AndroidPeerSdk
import com.betterhv.peer.android.AndroidWifiRole
import com.betterhv.peer.android.WirelessApproval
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
    private var allowedRole: AndroidBleRole? = null
    private var epoch = 0L
    private var cleanupIssue: String? = null
    @Volatile private var visible = false
    private var closed = false
    var draft: String = ""

    val rememberedLabel: String get() = preferences.getString("go-label", "").orEmpty()

    fun rememberLabel(label: String?) {
        if (label == null || label.isEmpty()) preferences.edit().remove("go-label").apply()
        else if (goLabelPattern.matches(label)) preferences.edit().putString("go-label", label).apply()
    }

    fun begin(network: AndroidHandoffNetwork, label: String?) {
        if (label != null && !goLabelPattern.matches(label)) { warn("网络标签限 1–13 个字母、数字、下划线或连字符"); return }
        scope.launch {
            lock.withLock {
                if (closed) return@withLock
                val token = ++epoch
                workflow?.cancelAndJoin()
                val cleanup = cleanupIssue
                cleanupIssue = null
                if (cleanup != null) {
                    state.value = DemoScreen.Discovery(network = network, notice = cleanup)
                    onIdle()
                    return@withLock
                }
                state.value = DemoScreen.Discovery(network = network, running = true, notice = "正在启动蓝牙发现")
                workflow = scope.launch(start = CoroutineStart.LAZY) { runNetwork(token, network, label) }
                workflow?.start()
            }
        }
    }

    fun discovery(action: DiscoveryAction) { operations?.trySend(action) }
    fun sendText(body: String) { session?.sendText(body) }
    fun sendBook(uri: Uri) { session?.sendBook(uri) }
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
                is DemoScreen.Live -> {
                    current.session.file?.takeIf { it.phase == FilePhase.ASKING }?.let { session?.approve(it.id, false) }
                    if (openingDocument) return@launch
                    var idleSince = SystemClock.elapsedRealtime()
                    while (!visible && state.value is DemoScreen.Live) {
                        delay(1_000)
                        if ((state.value as? DemoScreen.Live)?.session?.file != null) idleSince = SystemClock.elapsedRealtime()
                        if (SystemClock.elapsedRealtime() - idleSince >= 30_000) { disconnect("连接因后台空闲结束"); break }
                    }
                }
            }
        }
    }

    fun checkPermissions() {
        val network = when (val current = state.value) {
            is DemoScreen.Discovery -> current.network.takeIf { current.running }
            is DemoScreen.Verifying -> current.network
            is DemoScreen.Live -> current.info.network
        } ?: return
        if (DemoPermissions.missing(app, network).isNotEmpty() || !DemoPermissions.bluetoothEnabled(app) ||
            !DemoPermissions.locationEnabled(app)) disconnect("请检查蓝牙、定位开关与应用权限")
    }

    fun disconnect(notice: String = "连接已结束") = scope.launch {
        lock.withLock {
            ++epoch
            val network = activeNetwork()
            workflow?.cancelAndJoin()
            workflow = null
            state.value = DemoScreen.Discovery(network = network, notice = cleanupIssue ?: notice)
            cleanupIssue = null
            onIdle()
        }
    }

    suspend fun pairedDevices(): List<PairedRow> = lock.withLock {
        val existing = sdk
        if (existing != null) aliases.rows(existing.pairedPeers()) else useIdentity { aliases.rows(it.pairedPeers()) }
    }

    fun renamePeer(id: String, alias: String) = aliases.rename(id, alias)

    suspend fun forgetPeer(id: String): Boolean = lock.withLock {
        ++epoch
        val network = activeNetwork()
        workflow?.cancelAndJoin()
        workflow = null
        try {
            useIdentity { it.revoke(peerBytes(id)) }.also { aliases.forget(id) }
        } finally {
            state.value = DemoScreen.Discovery(network = network, notice = "本机配对记录已更新")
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

    private suspend fun runNetwork(token: Long, network: AndroidHandoffNetwork, label: String?) {
        var owner: AndroidPeerSdk? = null
        var authenticated: AndroidHandoffSession? = null
        var notice: String? = null
        try {
            recovery.join()
            if (DemoPermissions.missing(app, network).isNotEmpty() || !DemoPermissions.bluetoothEnabled(app) ||
                !DemoPermissions.locationEnabled(app)) {
                notice = "请检查蓝牙、定位开关与应用权限"
                return
            }
            val roles = if (network == AndroidHandoffNetwork.P2P) setOf(AndroidWifiRole.GROUP_OWNER) else emptySet()
            val peerSdk = AndroidPeerSdk.openForHandoff(app, directory = directory, verifiedWifiRoles = roles,
                goNetworkNameLabel = label.takeIf { network == AndroidHandoffNetwork.P2P },
                consent = { approval -> confirmWireless(token, approval) })
            owner = peerSdk
            sdk = peerSdk
            val actions = Channel<DiscoveryAction>(16)
            operations = actions
            val selection = DiscoveryWorkflow(network, aliases, actions) { state.value = it }.select(peerSdk)
            operations = null
            actions.close()
            val radio = selection.radio
            allowedRole = radio.role
            val remote = selection.expected
            state.value = DemoScreen.Verifying(network, selection.title,
                if (remote == null) "正在建立安全连接" else "正在验证已配对设备")
            val auth = if (remote != null) AndroidHandoffAuthentication.Resume(remote)
            else if (radio.role == AndroidBleRole.CENTRAL) AndroidHandoffAuthentication.Pair { enterPin() }
            else AndroidHandoffAuthentication.Incoming { code -> showPin(code) }

            val live = radio.use {
                peerSdk.establishHandoff(AndroidHandoffRequest(radio, auth)) { stage ->
                    when (stage) {
                        AndroidHandoffStage.ADVERTISING_READY -> verifyStage("蓝牙已就绪")
                        AndroidHandoffStage.BLE_STOPPED -> { clearPin(); verifyStage("已释放蓝牙，正在建立网络") }
                        AndroidHandoffStage.WIRELESS_READY -> verifyStage("直连网络已就绪，正在验证对端")
                        AndroidHandoffStage.SESSION_READY -> verifyStage("已验证对端，正在协商应用协议")
                    }
                }
            }
            authenticated = live
            clearSecrets()
            draft = ""
            val business = DemoSession(live, radio.hint.nonce, storage) { visible }
            session = business
            business.start()
            val title = aliases.alias(live.info.peerId) ?: "设备 ${live.info.peerId.toHex().take(8).uppercase()}"
            business.ui.takeWhile { update ->
                state.value = DemoScreen.Live(live.info, title, update)
                if (!update.connected) notice = update.notice
                update.connected
            }.collect { }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            notice = when (failure) {
                is DemoFailure -> readable(failure.reason)
                else -> "连接未完成，请检查网络和配对记录后重试"
            }
        } finally {
            withContext(NonCancellable) {
                operations?.close()
                operations = null
                clearSecrets()
                val business = session
                val result = runCatching { if (business != null) business.shutdown() else authenticated?.shutdown() }
                if (result.isFailure) {
                    notice = "连接清理未确认，请检查本机 Wi-Fi 和蓝牙"
                    cleanupIssue = notice
                }
                withContext(Dispatchers.IO) { owner?.close() }
                session = null
                sdk = null
                allowedRole = null
                if (token == epoch) {
                    state.value = DemoScreen.Discovery(network = network, notice = notice)
                    onIdle()
                }
            }
        }
    }

    private suspend fun confirmWireless(token: Long, approval: WirelessApproval): Boolean {
        val current = state.value as? DemoScreen.Verifying ?: return false
        if (token != epoch || !visible || current.network != AndroidHandoffNetwork.P2P ||
            allowedRole != AndroidBleRole.PERIPHERAL || approval.role != AndroidWifiRole.GROUP_OWNER ||
            !DemoPermissions.mayHostGroup(app) || wirelessApproval != null) return false
        val answer = CompletableDeferred<Boolean>()
        wirelessApproval = answer
        state.value = current.copy(stage = "等待授权创建本机直连网络", needsWirelessApproval = true)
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

    private fun activeNetwork(): AndroidHandoffNetwork? = when (val current = state.value) {
        is DemoScreen.Discovery -> current.network
        is DemoScreen.Verifying -> current.network
        is DemoScreen.Live -> current.info.network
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
