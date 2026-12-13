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
import com.betterhv.peer.android.AndroidBleBootstrapDiagnostic
import com.betterhv.peer.android.AndroidBleEchoDiagnostic
import com.betterhv.peer.android.AndroidBleLanHandoff
import com.betterhv.peer.android.AndroidBleRole
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Debug-only BLE interoperability diagnostics. */
class BleEchoDiagnosticActivity : Activity() {
  private data class BootstrapOptions(
    val mode: AndroidBleBootstrapDiagnostic.Mode,
    val role: AndroidBleRole,
    val cap247: Boolean,
  )

  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
  private var job: Job? = null
  private var diagnostic: AutoCloseable? = null
  private lateinit var peripheral: Switch
  private lateinit var forced: Switch
  private lateinit var start: Button
  private lateinit var cancel: Button
  private lateinit var log: TextView
  private lateinit var scroller: ScrollView
  private var pendingRole: AndroidBleRole? = null
  private var rounds = 30
  private var bootstrap: BootstrapOptions? = null
  private var handoff: AndroidBleLanHandoff.Options? = null
  private var stagedPairCode: AndroidBleLanHandoff.StagedPairCode? = null
  private var destroyed = false

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    var inputError: String? = null
    var autoStart = false
    var force23 = false
    try {
      val protocol = extra("protocol", "echo")
      require(protocol in setOf("echo", "bootstrap", "ble-handoff")) { "Invalid protocol" }
      if (protocol == "ble-handoff") {
        val mode = readHandoffMode()
        require(claimPairCode(mode)) { "Another Pair attempt owns the staged invitation" }
        handoff = handoffOptions(mode)
        pendingRole = savedInstanceState?.getString("pending_role")?.let { AndroidBleRole.valueOf(it) }
        autoStart = extra("auto_start", false)
      } else if (protocol == "bootstrap") {
        val role = readRole()
        val mode = when (extra("bootstrap_mode", "")) {
          "pair" -> AndroidBleBootstrapDiagnostic.Mode.PAIR
          "resume" -> AndroidBleBootstrapDiagnostic.Mode.RESUME
          else -> throw IllegalArgumentException("bootstrap_mode must be pair or resume")
        }
        rounds = extra("rounds", 1)
        require(rounds in 1..30) { "BLE bootstrap rounds must be in 1..30" }
        force23 = extra("force_mtu_23", false)
        val cap247 = extra("force_mtu_247", false)
        require(!force23 || !cap247) { "Select one BLE bootstrap MTU cap" }
        autoStart = extra("auto_start", false)
        bootstrap = BootstrapOptions(mode, role, cap247)
      } else {
        rounds = intent.getIntExtra("rounds", 30).coerceIn(1, 30)
        force23 = intent.getBooleanExtra("force_mtu_23", false)
        autoStart = intent.getBooleanExtra("auto_start", false)
      }
    } catch (invalid: IllegalArgumentException) {
      inputError = invalid.message ?: "Invalid BLE diagnostic options"
    }
    val layout = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(32, 32, 32, 32)
    }
    peripheral = Switch(this).apply {
      text = "Run as peripheral (advertise and echo)"
      isChecked = bootstrap == null &&
        (savedInstanceState?.getBoolean("peripheral") ?: (intent.getStringExtra("role") == "peripheral"))
    }
    forced = Switch(this).apply {
      text = if (bootstrap?.cap247 == true) "Cap ATT MTU at 247" else "Force ATT MTU 23 fragmentation"
      isChecked = bootstrap?.cap247 == true || (savedInstanceState?.getBoolean("force_mtu_23") ?: force23)
    }
    start = Button(this).apply {
      text = handoff?.let { "Run ${it.network.name} ${it.mode.name.lowercase()} as ${it.role.name.lowercase()}" }
        ?: bootstrap?.let { "Run $rounds BLE bootstrap ${it.mode.name.lowercase()} rounds as ${it.role.name.lowercase()}" }
        ?: "Run $rounds BLE echo rounds"
      setOnClickListener { requestOrRun() }
    }
    cancel = Button(this).apply {
      text = "Cancel"
      isEnabled = false
      setOnClickListener { stop() }
    }
    log = TextView(this).apply { setTextIsSelectable(true) }
    scroller = ScrollView(this).apply { addView(log) }
    if (bootstrap == null && handoff == null) layout.addView(peripheral)
    if (handoff == null) layout.addView(forced)
    layout.addView(start)
    layout.addView(cancel)
    layout.addView(scroller, LinearLayout.LayoutParams(-1, 0, 1f))
    setContentView(layout)
    window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    setControls(busy = inputError != null || pendingRole != null, canCancel = false)
    if (inputError != null) {
      line("result=fail reason=invalid_options detail=$inputError${discardStagedPairCode()}")
    } else if (savedInstanceState == null && autoStart) {
      requestOrRun()
    }
  }

  private fun readRole(): AndroidBleRole = when (extra("role", "central")) {
    "central" -> AndroidBleRole.CENTRAL
    "peripheral" -> AndroidBleRole.PERIPHERAL
    else -> throw IllegalArgumentException("role must be central or peripheral")
  }

  private fun readHandoffMode(): AndroidBleLanHandoff.Mode = when (extra("handoff_mode", "")) {
    "pair" -> AndroidBleLanHandoff.Mode.PAIR
    "provision" -> AndroidBleLanHandoff.Mode.PROVISION
    "resume" -> AndroidBleLanHandoff.Mode.RESUME
    "lan_pair" -> AndroidBleLanHandoff.Mode.LAN_PAIR
    "revoke" -> AndroidBleLanHandoff.Mode.REVOKE
    else -> throw IllegalArgumentException("handoff_mode must be pair, provision, resume, lan_pair or revoke")
  }

  private fun handoffOptions(mode: AndroidBleLanHandoff.Mode): AndroidBleLanHandoff.Options {
    val keys = setOf("protocol", "handoff_mode", "role", "peer_id", "interface", "network", "host", "port", "prewarm",
      "udp_unavailable", "mtu", "mib", "timeout_ms", "auto_start", "client_mode", "network_name")
    require(intent.extras?.keySet()?.all { it in keys } == true) { "Unexpected BLE handoff extra" }
    val mtu = when (extra("mtu", 0)) {
      0 -> AndroidBleBootstrapDiagnostic.Mtu.NEGOTIATED
      23 -> AndroidBleBootstrapDiagnostic.Mtu.FORCE_23
      247 -> AndroidBleBootstrapDiagnostic.Mtu.CAP_247
      else -> throw IllegalArgumentException("mtu must be 0, 23 or 247")
    }
    val network = when (extra("network", "lan")) {
      "lan" -> AndroidBleLanHandoff.NetworkMode.LAN
      "p2p" -> AndroidBleLanHandoff.NetworkMode.P2P
      else -> throw IllegalArgumentException("network must be lan or p2p")
    }
    val clientMode = if (intent.hasExtra("client_mode")) when (extra("client_mode", "")) {
      "auto" -> AndroidBleLanHandoff.ClientMode.AUTO
      "native_gc" -> AndroidBleLanHandoff.ClientMode.NATIVE_GC
      "specifier" -> AndroidBleLanHandoff.ClientMode.SPECIFIER
      else -> throw IllegalArgumentException("Invalid P2P client mode")
    } else null
    return AndroidBleLanHandoff.Options(mode, readRole(),
      if (intent.hasExtra("peer_id")) extra("peer_id", "") else null, extra("interface", ""),
      host = if (intent.hasExtra("host")) extra("host", "") else null,
      port = extra("port", 0), prewarm = extra("prewarm", false), udpUnavailable = extra("udp_unavailable", false),
      mtu = mtu, mib = extra("mib", 8), timeoutMs = extra("timeout_ms", 90_000), network = network,
      clientMode = clientMode,
      networkNameLabel = if (intent.hasExtra("network_name")) extra("network_name", "") else null)
  }

  @Suppress("DEPRECATION")
  private inline fun <reified T : Any> extra(name: String, default: T): T {
    val extras = intent.extras ?: return default
    if (!extras.containsKey(name)) return default
    return extras.get(name) as? T ?: throw IllegalArgumentException("Invalid $name extra")
  }

  override fun onSaveInstanceState(outState: Bundle) {
    super.onSaveInstanceState(outState)
    outState.putBoolean("peripheral", peripheral.isChecked)
    outState.putBoolean("force_mtu_23", forced.isChecked)
    outState.putString("pending_role", pendingRole?.name)
  }

  private fun claimPairCode(mode: AndroidBleLanHandoff.Mode): Boolean {
    if (!mode.consumesCode || stagedPairCode != null) return true
    stagedPairCode = AndroidBleLanHandoff.claimStagedPairCode(noBackupFilesDir, mode)
    return stagedPairCode != null
  }

  private fun discardStagedPairCode(): String {
    val claim = stagedPairCode ?: return ""
    stagedPairCode = null
    return try {
      claim.discard()
      ""
    } catch (_: IOException) {
      " invitation_cleanup_failed=true"
    } catch (_: SecurityException) {
      " invitation_cleanup_failed=true"
    }
  }

  private fun requestOrRun() {
    if (destroyed || job?.isCompleted == false || pendingRole != null) return
    val mode = handoff?.mode
    if (mode != null && !claimPairCode(mode)) {
      line("result=fail reason=pair_busy")
      return
    }
    val role = handoff?.role ?: bootstrap?.role
      ?: if (peripheral.isChecked) AndroidBleRole.PERIPHERAL else AndroidBleRole.CENTRAL
    val needed = if (handoff?.mode?.usesBle == false) emptyList() else runtimePermissions(role)
    val wifi = if (handoff?.network == AndroidBleLanHandoff.NetworkMode.P2P) {
      listOf(Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_FINE_LOCATION) +
        if (Build.VERSION.SDK_INT >= 33) listOf(Manifest.permission.NEARBY_WIFI_DEVICES) else emptyList()
    } else emptyList()
    val permissions = (needed + wifi).distinct().filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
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
      val cleanup = discardStagedPairCode()
      line("result=fail reason=permission_denied role=${role.name.lowercase()} permissions=${denied.joinToString(",")}$cleanup")
      setControls(busy = false, canCancel = false)
    }
  }

  private fun runRounds(role: AndroidBleRole) {
    val forceMtu23 = forced.isChecked
    val pairCodeClaim = stagedPairCode
    stagedPairCode = null
    log.text = ""
    setControls(busy = true, canCancel = true)
    job = scope.launch {
      handoff?.let {
        runHandoff(it)
        return@launch
      }
      val options = bootstrap
      if (options != null) {
        runBootstrap(options, forceMtu23)
        return@launch
      }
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
        finishRun()
      }
    }.also { it.invokeOnCompletion { pairCodeClaim?.close() } }
  }

  private suspend fun runHandoff(options: AndroidBleLanHandoff.Options) {
    val mode = options.mode.name.lowercase()
    var terminal = false
    try {
      val directory = File(noBackupFilesDir, "peer-v5-wifi-direct-demo")
      AndroidBleLanHandoff.run(this, directory, options) { result ->
        terminal = terminal || result.startsWith("result=") || result == "provision=complete" ||
          result.startsWith("provision=incomplete") || result.startsWith("lan_pair=complete ") ||
          result.startsWith("revoke=complete ")
        line(result)
      }
    } catch (cancelled: CancellationException) {
      line("result=cancelled mode=$mode")
      throw cancelled
    } catch (_: Exception) {
      if (!terminal) line("result=fail mode=$mode reason=lan_or_local_state")
    } finally {
      finishRun()
    }
  }

  private suspend fun runBootstrap(options: BootstrapOptions, forceMtu23: Boolean) {
    val mode = options.mode.name.lowercase()
    val mtu = when {
      options.cap247 -> AndroidBleBootstrapDiagnostic.Mtu.CAP_247
      forceMtu23 -> AndroidBleBootstrapDiagnostic.Mtu.FORCE_23
      else -> AndroidBleBootstrapDiagnostic.Mtu.NEGOTIATED
    }
    var completed = 0
    var passed = 0
    var summary = false
    try {
      val client = AndroidBleBootstrapDiagnostic.open(this, options.role)
      diagnostic = client
      client.run(options.mode, mtu, rounds) { result ->
        if (result.startsWith("round=")) {
          completed++
          if (result.contains(" result=pass ")) passed++
        }
        if (result.startsWith("summary ")) summary = true
        line(result)
      }
    } catch (cancelled: CancellationException) {
      line("cancelled mode=$mode")
      throw cancelled
    } catch (failure: Exception) {
      line("FAIL bootstrap stopped mode=$mode")
    } finally {
      if (!summary) line("summary completed=$completed passed=$passed requested=$rounds mode=$mode")
      finishRun()
    }
  }

  private fun finishRun() {
    diagnostic?.close()
    diagnostic = null
    if (!destroyed) setControls(busy = false, canCancel = false)
  }

  private fun setControls(busy: Boolean, canCancel: Boolean) {
    start.isEnabled = !busy
    cancel.isEnabled = canCancel
    peripheral.isEnabled = !busy
    forced.isEnabled = !busy && bootstrap?.cap247 != true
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
    stagedPairCode?.close()
    stagedPairCode = null
    stop()
    scope.cancel()
    super.onDestroy()
  }

  private companion object {
    const val BLE_PERMISSIONS = 240
  }
}
