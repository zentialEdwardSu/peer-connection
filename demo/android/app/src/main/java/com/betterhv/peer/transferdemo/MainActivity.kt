package com.betterhv.peer.transferdemo

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.app.DownloadManager
import android.bluetooth.BluetoothAdapter
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.provider.Settings
import android.view.Gravity
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ScrollView
import android.widget.Toast
import com.betterhv.peer.android.AndroidHandoffNetwork
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class MainActivity : Activity() {
    private data class NetworkStart(val network: AndroidHandoffNetwork, val label: String?)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var frame: FrameLayout
    private var model: TransferViewModel? = null
    private var collect: Job? = null
    private var visible = false
    private var bound = false
    private var openingDocument = false
    private var pending: NetworkStart? = null
    private var export: ReceivedBook? = null
    private var chosenBook: Uri? = null
    private var chosenDestination: Uri? = null
    private var currentPage: TransferPage? = null
    private var incoming: AlertDialog? = null

    private val service = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            val connected = (binder as TransferService.Connection).model
            model = connected
            connected.visible(visible, openingDocument)
            chosenBook?.let(connected::sendBook)
            chosenBook = null
            val saved = export ?: (connected.ui.value as? DemoScreen.Live)?.session?.saved
            chosenDestination?.let { destination -> if (saved != null) connected.export(saved, destination) }
            chosenDestination = null
            export = null
            collect?.cancel()
            collect = scope.launch { connected.ui.collect { render(connected, it) } }
        }

        override fun onServiceDisconnected(name: ComponentName) {
            collect?.cancel()
            collect = null
            model = null
            currentPage?.close()
            currentPage = null
            frame.removeAllViews()
        }
    }

    @Suppress("DEPRECATION")
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        openingDocument = state?.getBoolean("document-picker") ?: false
        frame = FrameLayout(this).apply { setBackgroundColor(Colors.paper) }
        setContentView(frame)
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            frame.setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                val ime = insets.getInsets(WindowInsets.Type.ime())
                view.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom))
                insets
            }
        }
        frame.addView(text("近传", 30f, bold = true).apply { gravity = Gravity.CENTER },
            FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }

    override fun onStart() {
        super.onStart()
        visible = true
        bound = bindService(Intent(this, TransferService::class.java), service, Context.BIND_AUTO_CREATE)
    }

    override fun onResume() {
        super.onResume()
        model?.visible(true, openingDocument)
    }

    override fun onStop() {
        visible = false
        model?.visible(false, openingDocument)
        if (bound) unbindService(service)
        bound = false
        collect?.cancel()
        collect = null
        incoming?.dismiss()
        incoming = null
        currentPage?.close()
        currentPage = null
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("document-picker", openingDocument)
        super.onSaveInstanceState(outState)
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    @Deprecated("System back navigation")
    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        val current = model?.ui?.value
        if (current is DemoScreen.Verifying || current is DemoScreen.Live || current is DemoScreen.Discovery && current.running) {
            AlertDialog.Builder(this).setMessage("结束当前连接或发现？")
                .setPositiveButton("结束") { _, _ -> model?.disconnect() }.setNegativeButton("继续", null).show()
        } else super.onBackPressed()
    }

    internal fun startNetwork(network: AndroidHandoffNetwork, label: String? = null) {
        if (label != null && !goLabelPattern.matches(label)) {
            feedback("网络标签限 1–13 个字母、数字、下划线或连字符")
            return
        }
        val start = NetworkStart(network, label)
        pending = start
        val required = DemoPermissions.missing(this, network).toMutableSet()
        if (Manifest.permission.ACCESS_FINE_LOCATION in required) required += Manifest.permission.ACCESS_COARSE_LOCATION
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            !getPreferences(MODE_PRIVATE).getBoolean("asked-notifications", false)) {
            required += Manifest.permission.POST_NOTIFICATIONS
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked-notifications", true).apply()
        }
        if (required.isEmpty()) continueStart(start, prompt = true) else requestPermissions(required.toTypedArray(), PERMISSIONS)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != PERMISSIONS) return
        val start = pending ?: return
        if (DemoPermissions.missing(this, start.network).isNotEmpty()) {
            pending = null
            AlertDialog.Builder(this).setTitle("需要连接权限")
                .setMessage("授权附近设备与精确定位后，应用才能同时查找和广播。可以重试或到设置中授权。")
                .setPositiveButton("应用设置") { _, _ -> appSettings() }.setNegativeButton("返回", null).show()
            return
        }
        continueStart(start, prompt = true)
    }

    private fun continueStart(start: NetworkStart, prompt: Boolean) {
        if (!DemoPermissions.bluetoothEnabled(this)) {
            if (prompt) startActivityForResult(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE), ENABLE_BLUETOOTH)
            else { pending = null; feedback("请开启蓝牙后重新选择网络") }
            return
        }
        if (!DemoPermissions.locationEnabled(this)) {
            if (prompt) {
                AlertDialog.Builder(this).setTitle("请开启系统定位")
                    .setMessage("Android 使用定位开关控制蓝牙扫描与 Wi-Fi 直连权限。")
                    .setPositiveButton("定位设置") { _, _ -> startActivityForResult(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS), ENABLE_LOCATION) }
                    .setNegativeButton("返回") { _, _ -> pending = null }.show()
            } else { pending = null; feedback("请开启系统定位后重新选择网络") }
            return
        }
        pending = null
        val command = Intent(this, TransferService::class.java).setAction(TransferService.START)
            .putExtra(TransferService.NETWORK, start.network.name).putExtra(TransferService.LABEL, start.label)
        runCatching { startForegroundService(command) }.onFailure { feedback("请在应用前台启动传输") }
    }

    internal fun chooseBook() {
        openingDocument = true
        try {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*").putExtra(Intent.EXTRA_MIME_TYPES, BookKind.entries.map { it.mime }.toTypedArray()), OPEN_DOCUMENT)
        } catch (_: Exception) {
            openingDocument = false
            feedback("系统文件选择器不可用")
        }
    }

    internal fun createCopy(book: ReceivedBook) {
        export = book
        openingDocument = true
        try {
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType(book.offer.kind.mime).putExtra(Intent.EXTRA_TITLE, book.displayName), CREATE_DOCUMENT)
        } catch (_: Exception) {
            openingDocument = false
            export = null
            feedback("系统另存界面不可用")
        }
    }

    internal fun showDownloads() {
        runCatching { startActivity(Intent(DownloadManager.ACTION_VIEW_DOWNLOADS)) }
            .onFailure { feedback("可从系统下载目录的 PeerDemo 文件夹查看") }
    }

    @Deprecated("Uses SAF and Android runtime permission result callbacks")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            ENABLE_BLUETOOTH, ENABLE_LOCATION -> pending?.let { continueStart(it, prompt = false) }
            OPEN_DOCUMENT -> {
                openingDocument = false
                if (resultCode == RESULT_OK) data?.data?.let { uri ->
                    if (model == null) chosenBook = uri else model?.sendBook(uri)
                }
            }
            CREATE_DOCUMENT -> {
                openingDocument = false
                val book = export ?: (model?.ui?.value as? DemoScreen.Live)?.session?.saved
                export = null
                if (resultCode == RESULT_OK) data?.data?.let { destination ->
                    if (model == null) { export = book; chosenDestination = destination }
                    else if (book != null) model?.export(book, destination)
                }
            }
        }
    }

    internal fun appSettings() {
        startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
    }

    internal fun pairedDevices() {
        val service = model ?: return
        scope.launch {
            val devices = runCatching { service.pairedDevices() }.getOrElse { feedback("无法读取配对记录"); return@launch }
            if (isFinishing || !visible) return@launch
            val list = column().apply {
                setPadding(dp(18), 0, dp(18), dp(12))
                if (devices.isEmpty()) addFull(text("本机暂无配对记录", color = Colors.quiet))
                for (device in devices) {
                    addFull(action(device.alias ?: "设备 ${device.id.take(8).uppercase()}") { peerDetails(service, device) }, 5)
                }
            }
            AlertDialog.Builder(this@MainActivity).setTitle("已配对设备").setView(ScrollView(this@MainActivity).apply { addView(list) })
                .setPositiveButton("完成", null).show()
        }
    }

    private fun peerDetails(service: TransferViewModel, device: PairedRow) {
        AlertDialog.Builder(this).setTitle(device.alias ?: "已配对设备")
            .setMessage(device.id + if (device.resume) "\n支持配对恢复" else "\n需核对恢复记录")
            .setPositiveButton("重命名") { _, _ ->
                val input = EditText(this).apply { setSingleLine(); setText(device.alias.orEmpty()) }
                AlertDialog.Builder(this).setTitle("本机显示名称").setView(input)
                    .setPositiveButton("保存") { _, _ -> runCatching { service.renamePeer(device.id, input.text.toString()) }
                        .onFailure { feedback("名称最多 64 个字符") } }.setNegativeButton("取消", null).show()
            }.setNegativeButton("忘记") { _, _ ->
                AlertDialog.Builder(this).setMessage("仅删除本机记录。继续？").setNegativeButton("取消", null)
                    .setPositiveButton("忘记") { _, _ -> scope.launch {
                        runCatching { service.forgetPeer(device.id) }.onFailure { feedback("无法删除配对记录") }
                    } }.show()
            }.setNeutralButton("返回", null).show()
    }

    private fun render(service: TransferViewModel, screen: DemoScreen) {
        if (screen is DemoScreen.Verifying) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val compatible = when (screen) {
            is DemoScreen.Discovery -> currentPage is DiscoveryPage
            is DemoScreen.Verifying -> currentPage is VerificationPage
            is DemoScreen.Live -> currentPage is LivePage
        }
        if (!compatible) {
            currentPage?.close()
            currentPage = when (screen) {
                is DemoScreen.Discovery -> DiscoveryPage(this, service)
                is DemoScreen.Verifying -> VerificationPage(this, service)
                is DemoScreen.Live -> LivePage(this, service)
            }
            frame.removeAllViews()
            frame.addView(checkNotNull(currentPage).view, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        }
        currentPage?.render(screen)
        if (screen is DemoScreen.Discovery && screen.incoming) {
            if (incoming == null) {
                incoming = AlertDialog.Builder(this).setTitle("附近设备请求连接").setMessage("确认后会验证对方身份，再启用收发。")
                    .setPositiveButton("接受") { _, _ -> service.discovery(DiscoveryAction.Accept) }
                    .setNegativeButton("拒绝") { _, _ -> service.discovery(DiscoveryAction.Reject) }
                    .setOnCancelListener { service.discovery(DiscoveryAction.Reject) }.show().also {
                        it.window?.setGravity(Gravity.BOTTOM)
                    }
            }
        } else {
            incoming?.dismiss()
            incoming = null
        }
    }

    internal fun feedback(message: String) = Toast.makeText(this, message, Toast.LENGTH_SHORT).show()

    private companion object {
        const val PERMISSIONS = 100
        const val ENABLE_BLUETOOTH = 101
        const val ENABLE_LOCATION = 102
        const val OPEN_DOCUMENT = 103
        const val CREATE_DOCUMENT = 104
    }
}
