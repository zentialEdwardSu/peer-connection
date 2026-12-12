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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Debug-only BLE interoperability client for a peer running the Windows echo command. */
class BleEchoDiagnosticActivity : Activity() {
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
  private var job: Job? = null
  private var diagnostic: AndroidBleEchoDiagnostic? = null
  private lateinit var forced: Switch
  private lateinit var start: Button
  private lateinit var cancel: Button
  private lateinit var log: TextView
  private lateinit var scroller: ScrollView
  private var permissionPending = false

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    val layout = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(32, 32, 32, 32)
    }
    forced = Switch(this).apply {
      text = "Force ATT MTU 23 fragmentation"
      isChecked = intent.getBooleanExtra("force_mtu_23", false)
    }
    val rounds = intent.getIntExtra("rounds", 30).coerceIn(1, 30)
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
    layout.addView(forced)
    layout.addView(start)
    layout.addView(cancel)
    layout.addView(scroller, LinearLayout.LayoutParams(-1, 0, 1f))
    setContentView(layout)
    window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
  }

  private fun requestOrRun() {
    if (job?.isActive == true || permissionPending) return
    val permissions = if (Build.VERSION.SDK_INT >= 31) {
      arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
    } else {
      arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
    }.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
    if (permissions.isNotEmpty()) {
      permissionPending = true
      requestPermissions(permissions.toTypedArray(), BLE_PERMISSIONS)
    } else {
      runRounds()
    }
  }

  @Deprecated("Activity permission callback")
  override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, results: IntArray) {
    super.onRequestPermissionsResult(requestCode, permissions, results)
    if (requestCode != BLE_PERMISSIONS) return
    permissionPending = false
    if (results.isNotEmpty() && results.all { it == PackageManager.PERMISSION_GRANTED }) {
      runRounds()
    } else {
      line("FAIL Bluetooth scan/connect permissions were denied")
    }
  }

  private fun runRounds() {
    val rounds = intent.getIntExtra("rounds", 30).coerceIn(1, 30)
    val forceMtu23 = forced.isChecked
    log.text = ""
    start.isEnabled = false
    cancel.isEnabled = true
    forced.isEnabled = false
    job = scope.launch {
      var passed = 0
      try {
        val client = AndroidBleEchoDiagnostic.open(this@BleEchoDiagnosticActivity)
        diagnostic = client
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
      } catch (cancelled: CancellationException) {
        line("cancelled passed=$passed")
        throw cancelled
      } catch (failure: Exception) {
        line("FAIL diagnostic stopped: ${failure.message}")
      } finally {
        diagnostic?.close()
        diagnostic = null
        start.isEnabled = true
        cancel.isEnabled = false
        forced.isEnabled = true
      }
    }
  }

  private fun line(message: String) {
    Log.i("PeerBleEcho", message)
    log.append("$message\n")
    scroller.post { scroller.fullScroll(ScrollView.FOCUS_DOWN) }
  }

  private fun stop() {
    if (job?.isActive != true) return
    cancel.isEnabled = false
    job?.cancel()
    diagnostic?.close()
  }

  override fun onDestroy() {
    stop()
    scope.cancel()
    super.onDestroy()
  }

  private companion object {
    const val BLE_PERMISSIONS = 240
  }
}
