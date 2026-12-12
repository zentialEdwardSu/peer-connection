package com.betterhv.peer.android.demo

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import com.betterhv.peer.android.AndroidBleEchoDiagnostic
import com.betterhv.peer.android.AndroidBleRole
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Debug-only central and peripheral BLE interoperability diagnostic. */
class BleEchoDiagnosticActivity : Activity() {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
  private var job: Job? = null
  private var diagnostic: AndroidBleEchoDiagnostic? = null
  private lateinit var peripheral: Switch
  private lateinit var forced: Switch
  private lateinit var start: Button
  private lateinit var cancel: Button
  private lateinit var log: TextView
  private lateinit var scroller: ScrollView
  private var pendingRole: AndroidBleRole? = null
  private var rounds = 30
  private var destroyed = false

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    val layout = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(32, 32, 32, 32)
    }
    peripheral = Switch(this).apply {
      text = "Run as peripheral (advertise and echo)"
      isChecked = savedInstanceState?.getBoolean("peripheral") ?: (intent.getStringExtra("role") == "peripheral")
    }
    forced = Switch(this).apply {
      text = "Force ATT MTU 23 fragmentation"
      isChecked = savedInstanceState?.getBoolean("force_mtu_23") ?: intent.getBooleanExtra("force_mtu_23", false)
    }
    rounds = intent.getIntExtra("rounds", 30).coerceIn(1, 30)
    start = Button(this).apply {
      text = "Run $rounds BLE echo rounds"
      setOnClickListener { requestOrRun() }
    }
    cancel = Button(this).apply {
      text = "Cancel"
      isEnabled = false
      setOnClickListener { stop() }
    }
    log = TextView(this).apply { setTextIsSelectable(true) }
    scroller = ScrollView(this).apply { addView(log) }
    layout.addView(peripheral)
    layout.addView(forced)
    layout.addView(start)
    layout.addView(cancel)
    layout.addView(scroller, LinearLayout.LayoutParams(-1, 0, 1f))
    setContentView(layout)
    window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    if (savedInstanceState == null && intent.getBooleanExtra("auto_start", false)) requestOrRun()
  }

  override fun onSaveInstanceState(outState: Bundle) {
    super.onSaveInstanceState(outState)
    outState.putBoolean("peripheral", peripheral.isChecked)
    outState.putBoolean("force_mtu_23", forced.isChecked)
  }

  private fun requestOrRun() {
    if (destroyed || job?.isCompleted == false || pendingRole != null) return
    val role = if (peripheral.isChecked) AndroidBleRole.PERIPHERAL else AndroidBleRole.CENTRAL
    val permissions = runtimePermissions(role).filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
    if (permissions.isNotEmpty()) {
      pendingRole = role
      setControls(busy = true, canCancel = false)
      requestPermissions(permissions.toTypedArray(), BLE_PERMISSIONS)
    } else {
      runRounds(role)
    }
  }

  private fun runtimePermissions(role: AndroidBleRole): List<String> =
    if (Build.VERSION.SDK_INT >= 31) {
      val operation = when (role) {
        AndroidBleRole.CENTRAL -> Manifest.permission.BLUETOOTH_SCAN
        AndroidBleRole.PERIPHERAL -> Manifest.permission.BLUETOOTH_ADVERTISE
      }
      listOf(operation, Manifest.permission.BLUETOOTH_CONNECT)
    } else if (role == AndroidBleRole.CENTRAL) {
      listOf(Manifest.permission.ACCESS_FINE_LOCATION)
    } else {
      emptyList()
    }

  @Deprecated("Activity permission callback")
  override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, results: IntArray) {
    super.onRequestPermissionsResult(requestCode, permissions, results)
    if (requestCode != BLE_PERMISSIONS || destroyed) return
    val role = pendingRole ?: return
    pendingRole = null
    if (results.isNotEmpty() && results.all { it == PackageManager.PERMISSION_GRANTED }) {
      runRounds(role)
    } else {
      val denied = permissions.filterIndexed { index, _ -> results.getOrNull(index) != PackageManager.PERMISSION_GRANTED }
      line("FAIL permissions denied for ${role.name.lowercase()} ${denied.joinToString()}")
      setControls(busy = false, canCancel = false)
    }
  }

  private fun runRounds(role: AndroidBleRole) {
    val forceMtu23 = forced.isChecked
    log.text = ""
    setControls(busy = true, canCancel = true)
    job = scope.launch {
      var passed = 0
      try {
        val client = AndroidBleEchoDiagnostic.open(this@BleEchoDiagnosticActivity)
        diagnostic = client
        if (role == AndroidBleRole.PERIPHERAL) {
          client.runPeripheral(forceMtu23, rounds, ::line)
        } else {
          for (round in 1..rounds) {
            val result = client.round(forceMtu23)
            line("round=$round/$rounds $result")
            if (!result.startsWith("PASS ")) {
              line("stopped passed=$passed failed=1 remaining=${rounds - round}")
              return@launch
            }
            passed++
          }
          line("complete passed=$passed failed=0 remaining=0")
        }
      } catch (cancelled: CancellationException) {
        line(if (role == AndroidBleRole.CENTRAL) "cancelled passed=$passed" else "cancelled")
        throw cancelled
      } catch (failure: Exception) {
        line("FAIL diagnostic stopped: ${failure.message}")
      } finally {
        diagnostic?.close()
        diagnostic = null
        if (!destroyed) setControls(busy = false, canCancel = false)
      }
    }
  }

  private fun setControls(busy: Boolean, canCancel: Boolean) {
    start.isEnabled = !busy
    cancel.isEnabled = canCancel
    peripheral.isEnabled = !busy
    forced.isEnabled = !busy
  }

  private fun line(message: String) {
    if (destroyed) return
    Log.i("PeerBleEcho", message)
    log.append("$message\n")
    scroller.post { if (!destroyed) scroller.fullScroll(ScrollView.FOCUS_DOWN) }
  }

  private fun stop() {
    if (job?.isActive != true) return
    cancel.isEnabled = false
    job?.cancel()
    diagnostic?.close()
  }

  override fun onDestroy() {
    destroyed = true
    stop()
    scope.cancel()
    super.onDestroy()
  }

  private companion object {
    const val BLE_PERMISSIONS = 240
  }
}
