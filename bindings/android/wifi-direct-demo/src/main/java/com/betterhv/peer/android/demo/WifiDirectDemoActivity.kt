package com.betterhv.peer.android.demo

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.betterhv.peer.android.AndroidWifiDirectExperiment
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

class WifiDirectDemoActivity : Activity() {
  private enum class Command { RESTART, INVITE, CREDENTIALS, STOP }

  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
  private var commands: Channel<Command>? = null
  private var hostJob: Job? = null
  private lateinit var start: Button
  private lateinit var restart: Button
  private lateinit var invite: Button
  private lateinit var stop: Button
  private lateinit var credentials: Button
  private var credentialsDialog: android.app.AlertDialog? = null
  private lateinit var status: TextView
  private lateinit var error: TextView

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    val panel = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      val inset = (24 * resources.displayMetrics.density).toInt()
      setPadding(inset, inset * 2, inset, inset)
    }
    start = panel.button("Start Wi-Fi Direct host", ::requestStart)
    restart = panel.button("Restart V5 listener") { commands?.trySend(Command.RESTART) }
    invite = panel.button("New V5 invitation") { commands?.trySend(Command.INVITE) }
    stop = panel.button("Stop host") { commands?.trySend(Command.STOP) }
    credentials = panel.button("Show Kindle group credentials") { commands?.trySend(Command.CREDENTIALS) }
    status = TextView(this).apply {
      text = "Connect to Wi-Fi and enable Location before starting."
      textSize = 16f
      setTextIsSelectable(true)
      panel.addView(this)
    }
    error = TextView(this).apply { panel.addView(this) }
    setContentView(ScrollView(this).apply { addView(panel) })
    setRunning(false)
  }

  private fun LinearLayout.button(label: String, action: () -> Unit) = Button(context).also {
    it.text = label
    it.setOnClickListener { action() }
    addView(it)
  }

  private fun requestStart() {
    val permissions = buildList {
      add(Manifest.permission.ACCESS_COARSE_LOCATION)
      add(Manifest.permission.ACCESS_FINE_LOCATION)
      if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.NEARBY_WIFI_DEVICES)
    }
    if (permissions.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }) {
      runHost()
    } else {
      requestPermissions(permissions.toTypedArray(), WIFI_PERMISSIONS)
    }
  }

  override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
    super.onRequestPermissionsResult(code, permissions, results)
    if (code != WIFI_PERMISSIONS) return
    if (results.isNotEmpty() && results.all { it == PackageManager.PERMISSION_GRANTED }) runHost()
    else error.text = "The host needs precise location and, where requested, Nearby devices permission."
  }

  private fun runHost() {
    if (hostJob?.isActive == true) return
    setRunning(true)
    status.text = "Starting Wi-Fi Direct host…"
    error.text = ""
    val input = Channel<Command>(Channel.CONFLATED)
    commands = input
    hostJob = scope.launch {
      try {
        AndroidWifiDirectExperiment.run(applicationContext, consent = { true }) {
          val experiment = this
          coroutineScope {
            val updates = launch { experiment.status.collect(::show) }
            try {
              for (command in input) {
                if (command == Command.STOP) break
                error.text = ""
                try {
                  when (command) {
                    Command.RESTART -> experiment.restartListener()
                    Command.INVITE -> experiment.refreshInvitation()
                    Command.CREDENTIALS -> experiment.withGroupCredentials { ssid, password ->
                      credentialsDialog?.dismiss()
                      credentialsDialog = android.app.AlertDialog.Builder(this@WifiDirectDemoActivity)
                        .setTitle("Join this group on the Kindle")
                        .setMessage("SSID: $ssid\nPassword: ${password.decodeToString()}")
                        .setPositiveButton("Close", null).create().also { dialog ->
                          dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                          dialog.show()
                        }
                    }
                    Command.STOP -> break
                  }
                } catch (cancelled: CancellationException) {
                  throw cancelled
                } catch (failure: Exception) {
                  error.text = failure.message ?: "Wi-Fi Direct command failed"
                }
              }
            } finally {
              updates.cancel()
            }
          }
        }
        status.text = "Host stopped. Original Wi-Fi association and default network verified."
      } catch (cancelled: CancellationException) {
        throw cancelled
      } catch (failure: Exception) {
        status.text = "Host stopped"
        error.text = failure.message ?: "Wi-Fi Direct setup failed"
      } finally {
        input.close()
        commands = null
        setRunning(false)
      }
    }
  }

  private fun show(value: AndroidWifiDirectExperiment.Status) {
    status.text = buildString {
      appendLine("Windows discovery name: ${value.deviceName}")
      appendLine("Group frequency: ${value.frequencyMhz} MHz")
      appendLine("V5 TCP: ${value.tcpEndpoint ?: "Stopped"}")
      appendLine("V5 QUIC: ${value.quicEndpoint ?: "Stopped"}")
      appendLine("V5 discovery UDP: ${value.discoveryEndpoint ?: "Stopped"}")
      appendLine("V5 peer ID: ${value.peerId}")
      appendLine("V5 invitation: ${value.invitation ?: "None"}")
      appendLine("Authenticated connections: ${value.authenticatedConnections}")
      appendLine("Completed echoes: ${value.completedEchoes}")
      appendLine("Last echo carrier: ${value.lastEchoCarrier ?: "None"}")
      append("Original Wi-Fi and default network: ${if (value.staPreserved) "Verified" else "Changed"}")
    }
    value.error?.let { error.text = it }
  }

  private fun setRunning(running: Boolean) {
    start.isEnabled = !running
    restart.isEnabled = running
    invite.isEnabled = running
    stop.isEnabled = running
    credentials.isEnabled = running
    if (!running) {
      credentialsDialog?.dismiss()
      credentialsDialog = null
    }
  }

  override fun onDestroy() {
    scope.cancel()
    super.onDestroy()
  }

  private companion object {
    const val WIFI_PERMISSIONS = 1
  }
}
