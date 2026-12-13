package com.betterhv.peer.transferdemo

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.IBinder
import android.os.PowerManager
import com.betterhv.peer.android.AndroidHandoffNetwork
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class TransferService : Service() {
    inner class Connection : Binder() { internal val model: TransferViewModel get() = viewModel }

    private val workers = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var foreground = false
    private lateinit var viewModel: TransferViewModel
    private lateinit var wakeLock: PowerManager.WakeLock
    private lateinit var notifications: NotificationManager
    private val connection = Connection()

    override fun onCreate() {
        super.onCreate()
        notifications = checkNotNull(getSystemService(NotificationManager::class.java))
        notifications.createNotificationChannel(NotificationChannel(CHANNEL_ID, "附近传输", NotificationManager.IMPORTANCE_LOW))
        wakeLock = checkNotNull(getSystemService(PowerManager::class.java))
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "$packageName:book-transfer")
        wakeLock.setReferenceCounted(false)
        viewModel = TransferViewModel(applicationContext, ::stopSessionNotification)
        workers.launch { viewModel.ui.collect(::reflect) }
        workers.launch {
            while (isActive) {
                delay(5_000)
                if (foreground) viewModel.checkPermissions()
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder = connection

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            START -> {
                val network = AndroidHandoffNetwork.entries.firstOrNull { it.name == intent.getStringExtra(NETWORK) }
                if (network == null || DemoPermissions.missing(this, network).isNotEmpty()) {
                    stopSessionNotification()
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                try {
                    startForeground(NOTIFICATION_ID, notification(null), ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
                } catch (_: RuntimeException) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                foreground = true
                viewModel.begin(network, intent.getStringExtra(LABEL))
            }
            CANCEL -> if (foreground) viewModel.cancelBook() else stopSelf()
            DISCONNECT -> if (foreground) viewModel.disconnect() else stopSelf()
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (foreground) viewModel.disconnect()
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        workers.cancel()
        if (wakeLock.isHeld) wakeLock.release()
        if (foreground) stopForeground(STOP_FOREGROUND_REMOVE)
        val model = viewModel
        CoroutineScope(Dispatchers.Main.immediate).launch { model.shutdown() }
        super.onDestroy()
    }

    private fun stopSessionNotification() {
        if (wakeLock.isHeld) wakeLock.release()
        if (foreground) {
            foreground = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    @SuppressLint("MissingPermission", "WakelockTimeout")
    private fun reflect(screen: DemoScreen) {
        if (!foreground) return
        val file = (screen as? DemoScreen.Live)?.session?.file
        val transferring = file?.phase in setOf(FilePhase.SENDING, FilePhase.RECEIVING, FilePhase.VERIFYING)
        if (transferring && !wakeLock.isHeld) wakeLock.acquire(960_000)
        if (!transferring && wakeLock.isHeld) wakeLock.release()
        if (android.os.Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) {
            notifications.notify(NOTIFICATION_ID, notification(screen))
        }
    }

    private fun notification(screen: DemoScreen?): Notification {
        val file = (screen as? DemoScreen.Live)?.session?.file
        val title = (screen as? DemoScreen.Live)?.label ?: "近传"
        val subtitle = when (screen) {
            is DemoScreen.Verifying -> "正在验证连接"
            is DemoScreen.Live -> if (file == null) "会话已连接" else when (file.phase) {
                FilePhase.PREPARING -> "正在准备电子书"
                FilePhase.WAITING, FilePhase.ASKING -> "等待文件确认"
                FilePhase.SENDING, FilePhase.RECEIVING -> "正在传输电子书"
                FilePhase.VERIFYING -> "正在校验文件"
                FilePhase.CANCELLING -> "正在取消传输"
            }
            else -> "正在发现附近设备"
        }
        val returnToApp = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(subtitle)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(returnToApp)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .apply {
                if (file != null) {
                    if (file.size > 0) setProgress(100, (file.bytes * 100 / file.size).toInt().coerceIn(0, 100), false)
                    addAction(Notification.Action.Builder(null, "取消传输", serviceAction(CANCEL, 1)).build())
                }
                addAction(Notification.Action.Builder(null, "断开", serviceAction(DISCONNECT, 2)).build())
            }.build()
    }

    private fun serviceAction(action: String, id: Int): PendingIntent = PendingIntent.getService(this, id,
        Intent(this, TransferService::class.java).setAction(action), PendingIntent.FLAG_IMMUTABLE)

    companion object {
        internal const val START = "com.betterhv.peer.transferdemo.START"
        internal const val NETWORK = "network"
        internal const val LABEL = "go_label"
        private const val CANCEL = "com.betterhv.peer.transferdemo.CANCEL"
        private const val DISCONNECT = "com.betterhv.peer.transferdemo.DISCONNECT"
        private const val CHANNEL_ID = "transfer"
        private const val NOTIFICATION_ID = 10
    }
}
