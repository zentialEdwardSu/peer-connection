package io.peerconnection.transferdemo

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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class MainActivity : Activity() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var frame: FrameLayout
    private var model: TransferViewModel? = null
    private var collect: Job? = null
    private var visible = false
    private var bound = false
    private var openingDocument = false
    private var pending = false
    private var pendingDiscoverable = false
    private var autoStarted = false
    private var discoveryMode = DemoDiscoveryMode.MIXED
    internal val discoveryStartLabel: String get() = when (discoveryMode) {
        DemoDiscoveryMode.MIXED -> "查找设备"
        DemoDiscoveryMode.MIXED_APPLICATION -> "自动发现（蓝牙应用配对）"
        DemoDiscoveryMode.BLUETOOTH -> "仅用蓝牙查找"
        DemoDiscoveryMode.BLUETOOTH_APPLICATION -> "仅用蓝牙查找（应用配对）"
        DemoDiscoveryMode.CLASSIC_HOST -> "等待经典蓝牙连接"
        DemoDiscoveryMode.CLASSIC_HOST_APPLICATION -> "等待经典蓝牙连接（应用配对）"
    }
    private var export: ReceivedBook? = null
    private var chosenFiles: List<Uri> = emptyList()
    private var chosenDestination: Uri? = null
    private var currentPage: TransferPage? = null

    private val service = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            val connected = (binder as TransferService.Connection).model
            model = connected
            connected.visible(visible, openingDocument)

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
        discoveryMode = DemoDiscoveryMode.stored(state?.getString("discovery-mode")
            ?: getPreferences(MODE_PRIVATE).getString("discovery-mode", null))
        pending = state?.getBoolean("discovery-pending") == true
        pendingDiscoverable = state?.getBoolean("discoverable-pending") == true
        openingDocument = state?.getBoolean("document-picker") ?: false
        if (state == null) receiveShare(intent) else chosenFiles = state.getParcelableArrayList<Uri>("shared-files").orEmpty()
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
        frame.addView(text("Mercury", 30f, bold = true).apply { gravity = Gravity.CENTER },
            FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        receiveShare(intent)
        model?.let { render(it, it.ui.value) }
    }

    @Suppress("DEPRECATION")
    private fun receiveShare(intent: Intent) {
        if (intent.action == Intent.ACTION_SEND || intent.action == Intent.ACTION_SEND_MULTIPLE) {
            val supplied = if (intent.action == Intent.ACTION_SEND_MULTIPLE)
                intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM).orEmpty()
            else listOfNotNull(intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM))
            chosenFiles = (supplied + readUris(intent)).distinct()
        }
    }

    private fun readUris(intent: Intent): List<Uri> {
        val clip = intent.clipData
        return (if (clip == null) emptyList() else (0 until clip.itemCount).mapNotNull { clip.getItemAt(it).uri }) +
            listOfNotNull(intent.data)
    }

    override fun onStart() {
        super.onStart()
        visible = true
        autoStarted = false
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
        currentPage?.close()
        currentPage = null
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("document-picker", openingDocument)
        outState.putString("discovery-mode", discoveryMode.name)
        outState.putBoolean("discovery-pending", pending)
        outState.putBoolean("discoverable-pending", pendingDiscoverable)
        outState.putParcelableArrayList("shared-files", ArrayList(chosenFiles))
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
        if (current is DemoScreen.Verifying || current is DemoScreen.Discovery && current.running) {
            AlertDialog.Builder(this).setMessage("结束当前连接或发现？")
                .setPositiveButton("结束") { _, _ -> model?.disconnect() }.setNegativeButton("继续", null).show()
        } else super.onBackPressed()
    }

    internal fun startDiscovery(mode: DemoDiscoveryMode = discoveryMode) {
        if (pending || pendingDiscoverable) return
        discoveryMode = mode
        getPreferences(MODE_PRIVATE).edit().putString("discovery-mode", mode.name).apply()
        autoStarted = true
        pending = true
        val required = if (mode.bluetoothOnly) DemoPermissions.missingBluetooth(this, mode.classicHost).toMutableSet()
            else DemoPermissions.missing(this).toMutableSet()
        if (Manifest.permission.ACCESS_FINE_LOCATION in required) required += Manifest.permission.ACCESS_COARSE_LOCATION
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            !getPreferences(MODE_PRIVATE).getBoolean("asked-notifications", false)) {
            required += Manifest.permission.POST_NOTIFICATIONS
            getPreferences(MODE_PRIVATE).edit().putBoolean("asked-notifications", true).apply()
        }
        if (required.isEmpty()) continueStart(true) else requestPermissions(required.toTypedArray(), PERMISSIONS)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == PERMISSIONS && pending) continueStart(true)
    }

    private fun continueStart(prompt: Boolean) {
        val bluetoothReady = DemoPermissions.canBle(this) || DemoPermissions.canClassic(this)
        val mode = discoveryMode
        if (mode.classicHost && DemoPermissions.canHostClassic(this)) {
            pending = false
            pendingDiscoverable = true
            @Suppress("DEPRECATION")
            startActivityForResult(Intent(BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE)
                .putExtra(BluetoothAdapter.EXTRA_DISCOVERABLE_DURATION, 120), DISCOVERABLE_BLUETOOTH)
            return
        }
        if (!mode.classicHost && (bluetoothReady || !mode.bluetoothOnly && DemoPermissions.canDiscover(this))) {
            pending = false
            startTransferService()
            return
        }
        val missing = if (mode.bluetoothOnly) DemoPermissions.missingBluetooth(this, mode.classicHost)
            else DemoPermissions.missing(this)
        if (missing.isNotEmpty()) {
            pending = false
            AlertDialog.Builder(this).setTitle("需要连接权限")
                .setPositiveButton("应用设置") { _, _ -> appSettings() }.setNegativeButton("取消", null).show()
            return
        }
        if (!DemoPermissions.bluetoothEnabled(this) && prompt) {
            startActivityForResult(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE), ENABLE_BLUETOOTH)
            return
        }
        if (!DemoPermissions.locationEnabled(this) && prompt) {
            AlertDialog.Builder(this).setTitle("请开启系统定位")
                .setMessage("Android 需要定位权限来查找附近设备。")
                .setPositiveButton("定位设置") { _, _ -> startActivityForResult(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS), ENABLE_LOCATION) }
                .setNegativeButton("取消") { _, _ -> pending = false }.show()
            return
        }
        pending = false
        feedback("当前无法查找设备，请检查连接权限")
    }

    private fun startTransferService() {
        val mode = discoveryMode
        val command = Intent(this, TransferService::class.java).setAction(TransferService.START)
            .putExtra(TransferService.BLUETOOTH_ONLY, mode.bluetoothOnly)
            .putExtra(TransferService.CLASSIC_HOST, mode.classicHost)
            .putExtra(TransferService.APPLICATION_PAIRING, mode.applicationPairing)
        runCatching { startForegroundService(command) }.onFailure { feedback("无法启动连接") }
    }

    internal fun chooseBook() {
        openingDocument = true
        try {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true), OPEN_DOCUMENT)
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
            .onFailure { feedback("可从系统下载目录的 Mercury 文件夹查看") }
    }

    @Deprecated("Uses SAF and Android runtime permission result callbacks")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            ENABLE_BLUETOOTH, ENABLE_LOCATION -> if (pending) continueStart(false)
            DISCOVERABLE_BLUETOOTH -> if (pendingDiscoverable) {
                pendingDiscoverable = false
                if (resultCode > 0 && discoveryMode.classicHost) startTransferService()
            }
            OPEN_DOCUMENT -> {
                openingDocument = false
                if (resultCode == RESULT_OK && data != null) {
                    val files = readUris(data).distinct()
                    for (uri in files) runCatching { contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION) }
                    if (model == null) chosenFiles = files else model?.sendFiles(files)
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

    internal fun showHistory() {
        val database = model?.history ?: return
        scope.launch {
            val records = kotlinx.coroutines.withContext(Dispatchers.IO) { database.records() }
            if (!visible) return@launch
            val list = column().apply {
                setPadding(dp(18), dp(8), dp(18), dp(12))
                if (records.isEmpty()) addFull(text("暂无记录", color = Colors.quiet))
                for (record in records) addFull(action("${record.name}\n${record.direction} · ${record.result}") {
                    AlertDialog.Builder(this@MainActivity).setTitle(record.name)
                        .setMessage("${record.peer}\n${android.text.format.Formatter.formatFileSize(this@MainActivity, record.size)}\n${java.text.DateFormat.getDateTimeInstance().format(java.util.Date(record.time))}")
                        .setPositiveButton("完成", null).show()
                }, 4)
            }
            AlertDialog.Builder(this@MainActivity).setTitle("传输历史")
                .setView(ScrollView(this@MainActivity).apply { addView(list) })
                .setNegativeButton("清空") { _, _ ->
                    AlertDialog.Builder(this@MainActivity).setMessage("清空传输历史？")
                        .setPositiveButton("清空") { _, _ -> scope.launch {
                            kotlinx.coroutines.withContext(Dispatchers.IO) { database.clear() }
                        } }.setNegativeButton("取消", null).show()
                }.setPositiveButton("完成", null).show()
        }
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
            }.setNeutralButton("接收设置") { _, _ ->
                AlertDialog.Builder(this).setTitle("接收设置")
                    .setSingleChoiceItems(arrayOf("逐次询问", "自动接收"), if (service.autoReceive(device.id)) 1 else 0) { dialog, choice ->
                        service.setAutoReceive(device.id, choice == 1)
                        dialog.dismiss()
                    }.setNegativeButton("取消", null).show()
            }.show()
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
        if (screen is DemoScreen.Live && screen.session.ready && screen.session.file == null && screen.session.queued == 0 && chosenFiles.isNotEmpty()) {
            val files = chosenFiles
            chosenFiles = emptyList()
            AlertDialog.Builder(this).setTitle(if (files.size == 1) "发送文件？" else "发送 ${files.size} 个文件？").setMessage(screen.label)
                .setPositiveButton("发送") { _, _ -> service.sendFiles(files) }
                .setNegativeButton("取消", null).show()
        }
        if (discoveryMode == DemoDiscoveryMode.MIXED && !pending && !pendingDiscoverable &&
            screen is DemoScreen.Discovery && !screen.running && screen.paired.isNotEmpty() && !autoStarted &&
            visible && DemoPermissions.canDiscover(this)) {
            autoStarted = true
            pending = true
            continueStart(false)
        }
    }

    internal fun feedback(message: String) = Toast.makeText(this, message, Toast.LENGTH_SHORT).show()

    private companion object {
        const val PERMISSIONS = 100
        const val ENABLE_BLUETOOTH = 101
        const val ENABLE_LOCATION = 102
        const val OPEN_DOCUMENT = 103
        const val CREATE_DOCUMENT = 104
        const val DISCOVERABLE_BLUETOOTH = 105
    }
}
