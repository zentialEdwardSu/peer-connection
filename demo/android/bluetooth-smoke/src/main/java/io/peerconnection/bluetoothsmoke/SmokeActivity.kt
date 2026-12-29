package io.peerconnection.bluetoothsmoke

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.bluetooth.BluetoothAdapter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.text.InputType
import android.util.Log
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import io.peerconnection.android.AndroidBluetoothPairingMode
import io.peerconnection.android.AndroidDiscoveryOptions
import io.peerconnection.android.AndroidDiscoverySourceStatus
import io.peerconnection.android.AndroidLinkMedium
import io.peerconnection.android.AndroidLinkProtocol
import io.peerconnection.android.AndroidLinkSelection
import io.peerconnection.android.AndroidNearbyBluetooth
import io.peerconnection.android.AndroidNearbyDevice
import io.peerconnection.android.AndroidNearbyDiscovery
import io.peerconnection.android.AndroidNearbyEvent
import io.peerconnection.android.AndroidNearbyId
import io.peerconnection.android.AndroidNearbyPairing
import io.peerconnection.android.AndroidPeer
import io.peerconnection.android.AndroidPeerSdk
import io.peerconnection.android.AndroidPeerException
import io.peerconnection.android.AndroidPipe
import io.peerconnection.android.AndroidSessionOptions
import io.peerconnection.android.TransportPermissions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.IOException
import java.net.SocketTimeoutException
import java.util.Locale
import java.util.UUID
import kotlin.coroutines.resume

class SmokeActivity : Activity() {
    private enum class SdkMode(val label: String) {
        GATT("gatt"), CLASSIC_DIAL("classic_dial"), CLASSIC_HOST("classic_host"),
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var status: TextView
    private lateinit var rows: LinearLayout
    private lateinit var start: Button
    private var test: Job? = null
    private var autoRun = false
    private var simultaneous = false
    private var applicationPairing = false
    private var observedBondAddress: String? = null
    private var classicTargetAddress: String? = null
    private var sdkMode = SdkMode.GATT
    private var targetShort: Int? = null
    private var oneTimePin: ByteArray? = null
    private var resumed = false
    private var testRunning = false
    private val debugBuild get() = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val margin = (16 * resources.displayMetrics.density).toInt()
            setPadding(margin, margin, margin, margin)
        }
        content.addView(TextView(this).apply {
            text = "Bluetooth SDK smoke test"
            textSize = 23f
        })
        content.addView(TextView(this).apply {
            text = "Select PC-BT-TEST. Use the pairing code shown on the Windows test host."
        })
        start = Button(this).apply {
            text = "Start fresh SDK test"
            setOnClickListener {
                sdkMode = SdkMode.GATT
                autoRun = false
                simultaneous = false
                applicationPairing = false
                begin()
            }
        }
        content.addView(start)
        content.addView(Button(this).apply {
            text = "Cancel test"
            setOnClickListener { test?.cancel() }
        })
        content.addView(Button(this).apply {
            text = "Native RFCOMM baseline"
            setOnClickListener {
                if (test?.isActive != true) {
                    simultaneous = false
                    beginNative()
                }
            }
        })
        rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        content.addView(rows)
        status = TextView(this)
        content.addView(status)
        setContentView(ScrollView(this).apply { addView(content) })
        if (debugBuild) {
            val code = intent.getStringExtra("targetShort")
            if (code != null && !code.matches(Regex("[0-9a-fA-F]{4}"))) {
                record("SDK_FAILED reason=InvalidTargetShort")
                return
            }
            targetShort = code?.toInt(16)
            val autoGatt = intent.getBooleanExtra("autoRun", false)
            val autoNative = intent.getBooleanExtra("autoNative", false)
            val autoHost = intent.getBooleanExtra("autoHost", false)
            val autoClassic = intent.getBooleanExtra("autoClassic", false)
            val checkBond = intent.getBooleanExtra("checkBond", false)
            applicationPairing = intent.getBooleanExtra("applicationPairing", false)
            simultaneous = intent.getBooleanExtra("simultaneous", false)
            if (listOf(autoGatt, autoNative, autoHost, autoClassic, checkBond).count { it } > 1) {
                record("SDK_FAILED reason=ConflictingTestModes")
            } else if (simultaneous && !(autoGatt || autoNative || autoHost || autoClassic)) {
                record("SDK_FAILED reason=SimultaneousRequiresTransferMode")
            } else if (applicationPairing && !(autoGatt || autoHost || autoClassic)) {
                record("SDK_FAILED reason=ApplicationPairingRequiresSdkTransferMode")
            } else if ((checkBond || applicationPairing) && !loadBondAddress()) {
                record("SDK_FAILED reason=InvalidPrivateCheckAddressFile")
            } else if (checkBond) {
                checkSystemBond()
            } else if (autoNative) {
                beginNativeFromFile()
            } else if (autoHost || autoClassic || autoGatt) {
                if (autoClassic && applicationPairing) {
                    classicTargetAddress = try {
                        readPrivateAddress("classic-address")
                    } catch (_: Exception) {
                        record("SDK_FAILED reason=InvalidPrivateClassicAddressFile")
                        return
                    }
                }
                sdkMode = when {
                    autoHost -> SdkMode.CLASSIC_HOST
                    autoClassic -> SdkMode.CLASSIC_DIAL
                    else -> SdkMode.GATT
                }
                autoRun = true
                if (!autoHost) try {
                    oneTimePin = consumePrivatePin()
                } catch (_: Exception) {
                    record("SDK_FAILED reason=InvalidPrivateCodeFile")
                    return
                }
                begin()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        updateScreenFlag()
    }

    override fun onPause() {
        resumed = false
        updateScreenFlag()
        super.onPause()
    }

    private fun updateScreenFlag() {
        if (resumed && testRunning) window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    }

    private fun setTestRunning(running: Boolean) {
        testRunning = running
        start.isEnabled = !running
        updateScreenFlag()
    }

    override fun onDestroy() {
        scope.cancel()
        oneTimePin?.fill(0)
        if (sdkMode == SdkMode.CLASSIC_HOST) clearHostCode()
        super.onDestroy()
    }

    private fun begin() {
        if (test?.isActive == true) return
        val permissions = when (sdkMode) {
            SdkMode.GATT -> TransportPermissions.bleDiscoveryRuntimePermissions()
            SdkMode.CLASSIC_DIAL -> TransportPermissions.classicDiscoveryRuntimePermissions()
            SdkMode.CLASSIC_HOST -> TransportPermissions.classicHostRuntimePermissions()
        }
        val required = permissions.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (required.isNotEmpty()) {
            val request = if (Build.VERSION.SDK_INT < 31 && Manifest.permission.ACCESS_FINE_LOCATION in required)
                required + Manifest.permission.ACCESS_COARSE_LOCATION else required
            requestPermissions(request.toTypedArray(), PERMISSIONS)
            return
        }
        runSmoke()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == NATIVE_PERMISSIONS) {
            if (grantResults.singleOrNull() == PackageManager.PERMISSION_GRANTED) beginNative()
            else record("NATIVE_FAILED reason=BluetoothPermissionDenied")
            return
        }
        if (requestCode == PERMISSIONS) {
            if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) runSmoke()
            else {
                oneTimePin?.fill(0)
                oneTimePin = null
                record("SDK_FAILED reason=BluetoothPermissionDenied")
            }
        }
    }

    private fun beginNative() {
        if (test?.isActive == true) return
        if (Build.VERSION.SDK_INT >= 31 &&
            checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.BLUETOOTH_CONNECT), NATIVE_PERMISSIONS)
            return
        }
        val address = EditText(this).apply {
            hint = "AA:BB:CC:DD:EE:FF"
            isSaveEnabled = false
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Bonded Windows Classic Bluetooth address")
            .setView(address)
            .setPositiveButton("Measure", null)
            .setNegativeButton("Cancel", null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val target = address.text.toString().trim().uppercase(Locale.ROOT)
                if (!BluetoothAdapter.checkBluetoothAddress(target)) {
                    address.error = "Enter the six-octet Classic address"
                } else {
                    address.text.clear()
                    dialog.dismiss()
                    runNative(target)
                }
            }
        }
        dialog.show()
    }

    private fun runNative(address: String) {
        if (test?.isActive == true) return
        test = scope.launch {
            setTestRunning(true)
            try {
                record("NATIVE_STARTED")
                val timing = NativeRfcommProbe.run(applicationContext, address, simultaneous)
                record("NATIVE_CONNECTED elapsed_ms=${timing.connectMillis}")
                reportTransfer("native", "android_to_windows", timing.uploadNanos)
                reportTransfer("native", "windows_to_android", timing.downloadNanos)
                record("NATIVE_OK")
            } catch (cancelled: CancellationException) {
                record("NATIVE_CANCELLED")
                throw cancelled
            } catch (failure: Exception) {
                reportFailure("NATIVE", failure)
            } finally {
                setTestRunning(false)
            }
        }
    }

    private fun beginNativeFromFile() {
        val address = try {
            readPrivateAddress("native-address")
        } catch (_: Exception) {
            record("NATIVE_FAILED reason=InvalidPrivateAddressFile")
            return
        }
        if (Build.VERSION.SDK_INT >= 31 &&
            checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            record("NATIVE_FAILED reason=BluetoothPermissionDenied")
            return
        }
        runNative(address)
    }

    private fun loadBondAddress(): Boolean = try {
        observedBondAddress = readPrivateAddress("check-address")
        true
    } catch (_: Exception) {
        false
    }

    private fun checkSystemBond() {
        val address = observedBondAddress.also { observedBondAddress = null } ?: return
        try {
            record("SYSTEM_BOND stage=check state=${SystemBondProbe(this, address).state()}")
        } catch (failure: Exception) {
            reportFailure("SDK", failure)
        }
    }

    private fun runSmoke() {
        if (test?.isActive == true) return
        val mode = sdkMode
        test = scope.launch {
            setTestRunning(true)
            status.text = ""
            val directory = File(noBackupFilesDir, "sdk-smoke-${SystemClock.elapsedRealtimeNanos()}")
            var pairingRejected = false
            val address = observedBondAddress.also { observedBondAddress = null }
            val probe = address?.let {
                SystemBondProbe(this@SmokeActivity, it, transition = { state ->
                    record("SYSTEM_BOND stage=transition state=$state")
                }) { reason ->
                    if (!pairingRejected) {
                        pairingRejected = true
                        record("SDK_FAILED reason=$reason")
                        test?.cancel()
                    }
                }
            }
            try {
                check(!applicationPairing || probe != null)
                probe?.start()
                verifyUnbonded(probe, "before")
                val peer = runRound(directory, phase = "pair", expected = null, mode, probe)
                try {
                    runRound(directory, phase = "resume", expected = peer, mode, probe).fill(0)
                } finally {
                    peer.fill(0)
                }
                val pairing = if (probe == null) "" else " pairing=application"
                record("SDK_OK rounds=2 mode=${mode.label}$pairing")
            } catch (cancelled: CancellationException) {
                if (!pairingRejected) record("SDK_CANCELLED")
                throw cancelled
            } catch (failure: Exception) {
                reportFailure("SDK", failure)
            } finally {
                probe?.close()
                classicTargetAddress = null
                oneTimePin?.fill(0)
                oneTimePin = null
                if (mode == SdkMode.CLASSIC_HOST) clearHostCode()
                setTestRunning(false)
                rows.removeAllViews()
            }
        }
    }

    private suspend fun runRound(
        directory: File, phase: String, expected: ByteArray?, mode: SdkMode, probe: SystemBondProbe?,
    ): ByteArray {
        var enteredCode = false
        val bluetooth = when {
            applicationPairing -> AndroidNearbyBluetooth(AndroidBluetoothPairingMode.APPLICATION)
            mode == SdkMode.GATT -> null
            else -> AndroidNearbyBluetooth(SMOKE_SERVICE)
        }
        record("SDK_OPEN_STARTED phase=$phase mode=${mode.label}")
        AndroidPeerSdk.openBluetoothOnly(this, directory = directory).use { sdk ->
            if (mode == SdkMode.CLASSIC_HOST) {
                return acceptClassic(sdk, checkNotNull(bluetooth), phase, expected, probe)
            }
            val started = SystemClock.elapsedRealtime()
            record("DISCOVERY_STARTED phase=$phase mode=${mode.label}")
            sdk.startNearbyDiscovery(
                session = AndroidSessionOptions(bluetoothOnly = true),
                options = AndroidDiscoveryOptions(ble = mode == SdkMode.GATT, udp = false, classic = mode == SdkMode.CLASSIC_DIAL),
                bluetooth = bluetooth,
                pairing = AndroidNearbyPairing(
                    enterInvitation = {
                        if (expected == null) {
                            (takePrivatePin() ?: askInvitation()).also { enteredCode = it != null }
                        } else null
                    },
                    showInvitation = { false },
                ),
            ).use { discovery ->
                val device = selectHost(discovery, started, phase, expected, classic = mode == SdkMode.CLASSIC_DIAL)
                record("HOST_SELECTED phase=$phase")
                if (applicationPairing) record("APP_CONNECT_STARTED phase=$phase path=${mode.label}")
                val connectingAt = SystemClock.elapsedRealtime()
                val connecting = if (mode == SdkMode.CLASSIC_DIAL && expected != null) {
                    discovery.reconnectClassic(device, expected)
                } else {
                    discovery.connect(device, RFCOMM)
                }
                connecting.use { peer ->
                    if (expected == null) check(enteredCode)
                    return verifyPeer(peer, phase, expected, connectingAt, probe)
                }
            }
        }
    }

    private suspend fun acceptClassic(
        sdk: AndroidPeerSdk, bluetooth: AndroidNearbyBluetooth, phase: String, expected: ByteArray?,
        probe: SystemBondProbe?,
    ): ByteArray {
        clearHostCode()
        try {
            sdk.publishClassic(bluetooth = bluetooth).use { host ->
                val pairing = if (probe == null) "" else " pairing=application"
                record("HOST_LISTENING phase=$phase$pairing")
                if (expected == null) {
                    val code = host.openInvitation()
                    try {
                        File(filesDir, "host-code").writeBytes(code)
                    } finally {
                        code.fill(0)
                    }
                    record("HOST_CODE_READY phase=$phase")
                }
                val connectingAt = SystemClock.elapsedRealtime()
                host.accept().use { peer ->
                    clearHostCode()
                    return verifyPeer(peer, phase, expected, connectingAt, probe)
                }
            }
        } finally {
            clearHostCode()
        }
    }

    private fun clearHostCode() {
        File(filesDir, "host-code").delete()
    }

    private suspend fun verifyPeer(
        peer: AndroidPeer, phase: String, expected: ByteArray?, connectingAt: Long, probe: SystemBondProbe? = null,
    ): ByteArray {
        val identity = peer.peerId()
        check(expected == null || identity.contentEquals(expected))
        check(peer.currentLink() == RFCOMM)
        verifyUnbonded(probe, "${phase}_connected")
        record("CONNECTED phase=$phase elapsed_ms=${SystemClock.elapsedRealtime() - connectingAt}")
        peer.openPipe(PIPE).use { pipe ->
            check(pipe.carrier == AndroidPipe.Carrier.RFCOMM)
            record("PIPE_READY phase=$phase elapsed_ms=${SystemClock.elapsedRealtime() - connectingAt}")
            exchange(pipe, phase)
            verifyUnbonded(probe, "${phase}_transferred")
        }
        return identity
    }

    private suspend fun verifyUnbonded(probe: SystemBondProbe?, stage: String) {
        if (probe == null) return
        var state = probe.state()
        if (state == "bonding") {
            withTimeoutOrNull(3_000) {
                while (state == "bonding") {
                    delay(100)
                    state = probe.state()
                }
            }
        }
        record("SYSTEM_BOND stage=$stage state=$state")
        check(state == "unbonded")
    }

    private suspend fun selectHost(
        discovery: AndroidNearbyDiscovery, started: Long, phase: String, expected: ByteArray?, classic: Boolean,
    ): AndroidNearbyDevice =
        coroutineScope {
            val found = LinkedHashMap<AndroidNearbyId, AndroidNearbyDevice>()
            val selected = CompletableDeferred<AndroidNearbyDevice>()
            val polling = launch {
                var first = true
                val bleRows = mutableSetOf<AndroidNearbyId>()
                val d4Rows = mutableSetOf<AndroidNearbyId>()
                val classicRows = mutableSetOf<AndroidNearbyId>()
                val sourceStatuses = mutableMapOf<String, String>()
                var nextStats = started
                while (true) {
                    val event = try {
                        discovery.nextEvent(500)
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (failure: Exception) {
                        if (debugBuild) {
                            reportDiscoveryStatuses(phase, discovery.sourceStatuses(), sourceStatuses)
                        }
                        throw failure
                    }
                    when (event) {
                        is AndroidNearbyEvent.Upsert -> {
                            val device = event.device
                            if (device.hasBle) bleRows.add(device.id)
                            else bleRows.remove(device.id)
                            // In this BLE-only picker, an RFCOMM choice comes from D4 bootstrap.
                            if (device.hasBle && RFCOMM in device.links) d4Rows.add(device.id)
                            else d4Rows.remove(device.id)
                            if (device.hasClassic) classicRows.add(device.id)
                            else classicRows.remove(device.id)
                            val hintedPeer = device.possiblePeerId
                            val matches = if (classic) {
                                val target = classicTargetAddress
                                device.hasClassic && (target == null || device.matchesClassicAddress(target))
                            } else when {
                                expected != null && hintedPeer != null -> hintedPeer.contentEquals(expected)
                                expected != null && autoRun -> false
                                targetShort != null -> device.shortCode == targetShort
                                else -> device.displayName == TARGET
                            }
                            if (matches && (classic || device.hasBle) && RFCOMM in device.links) {
                                found[device.id] = device
                                if (first) {
                                    record("HOST_DISCOVERED phase=$phase elapsed_ms=${SystemClock.elapsedRealtime() - started}")
                                    first = false
                                }
                                if (autoRun) selected.complete(device)
                            } else found.remove(device.id)
                        }
                        is AndroidNearbyEvent.Removed -> {
                            found.remove(event.id)
                            bleRows.remove(event.id)
                            d4Rows.remove(event.id)
                            classicRows.remove(event.id)
                        }
                        is AndroidNearbyEvent.Merged -> {
                            found.remove(event.from)
                            if (bleRows.remove(event.from)) bleRows.add(event.into)
                            if (d4Rows.remove(event.from)) d4Rows.add(event.into)
                            if (classicRows.remove(event.from)) classicRows.add(event.into)
                        }
                        null -> Unit
                    }
                    if (debugBuild) {
                        reportDiscoveryStatuses(phase, discovery.sourceStatuses(), sourceStatuses)
                        val now = SystemClock.elapsedRealtime()
                        if (now >= nextStats || selected.isCompleted) {
                            record("DISCOVERY_COUNTS phase=$phase ble_rows=${bleRows.size} " +
                                "d4_rows=${d4Rows.size} classic_rows=${classicRows.size} match=${found.isNotEmpty()}")
                            nextStats = now + 2_500
                        }
                    }
                    if (event == null) continue
                    rows.removeAllViews()
                    for (device in found.values) {
                        rows.addView(Button(this@SmokeActivity).apply {
                            text = if (phase == "resume") "Reconnect to PC-BT-TEST" else "Connect to PC-BT-TEST"
                            setOnClickListener { selected.complete(device) }
                        })
                    }
                }
            }
            try {
                selected.await()
            } finally {
                polling.cancelAndJoin()
                rows.removeAllViews()
            }
        }

    private fun consumePrivatePin(): ByteArray? {
        val bytes = readPrivateOnce("pair-code", 8) ?: return null
        return try {
            val valid = bytes.size == 6 || bytes.size == 7 && bytes[6] == 10.toByte()
            if (valid && (0 until 6).all { bytes[it] in 48..57 }) bytes.copyOf(6) else null
        } finally {
            bytes.fill(0)
        }
    }

    private fun readPrivateAddress(name: String): String {
        val bytes = readPrivateOnce(name, 19) ?: throw IllegalArgumentException("missing private address")
        return try {
            require(bytes.size == 17 || bytes.size == 18 && bytes[17] == 10.toByte())
            bytes.decodeToString(0, 17).uppercase(Locale.ROOT).also {
                require(BluetoothAdapter.checkBluetoothAddress(it))
            }
        } finally {
            bytes.fill(0)
        }
    }

    private fun reportDiscoveryStatuses(
        phase: String, statuses: List<AndroidDiscoverySourceStatus>, previous: MutableMap<String, String>,
    ) {
        for (status in statuses) {
            val state = when {
                status.available -> "ready"
                status.detail.contains("permission", ignoreCase = true) ||
                    status.detail.contains("SecurityException") -> "permission_denied"
                status.detail.contains("unsupported", ignoreCase = true) -> "unsupported"
                status.detail.contains("unavailable", ignoreCase = true) -> "unavailable"
                status.detail.contains("timeout", ignoreCase = true) -> "timeout"
                else -> "platform_failure"
            }
            val source = status.source.name
            if (previous.put(source, state) != state) {
                record("DISCOVERY_SOURCE phase=$phase source=$source state=$state")
            }
        }
    }

    private fun readPrivateOnce(name: String, limit: Int): ByteArray? {
        val file = File(filesDir, name)
        if (!file.isFile) return null
        val buffer = ByteArray(limit)
        return try {
            val count = file.inputStream().use { input ->
                var count = 0
                while (count < buffer.size) {
                    val read = input.read(buffer, count, buffer.size - count)
                    if (read < 0) break
                    count += read
                }
                count
            }
            check(file.delete())
            buffer.copyOf(count)
        } finally {
            buffer.fill(0)
            if (file.exists()) file.delete()
        }
    }

    private fun takePrivatePin(): ByteArray? = oneTimePin.also { oneTimePin = null }

    private suspend fun askInvitation(): ByteArray? = suspendCancellableCoroutine { answer ->
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            isSaveEnabled = false
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Windows pairing code")
            .setView(input)
            .setPositiveButton("Pair", null)
            .setNegativeButton("Cancel") { _, _ -> if (answer.isActive) answer.resume(null) }
            .setOnCancelListener { if (answer.isActive) answer.resume(null) }
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val code = input.text
                if (code.length != 6 || code.any { it !in '0'..'9' }) {
                    input.error = "Enter six digits"
                } else {
                    val digits = ByteArray(6) { code[it].code.toByte() }
                    input.text.clear()
                    if (answer.isActive) answer.resume(digits) else digits.fill(0)
                    dialog.dismiss()
                }
            }
        }
        answer.invokeOnCancellation { runOnUiThread { input.text.clear(); dialog.dismiss() } }
        if (answer.isActive) dialog.show()
    }

    private suspend fun exchange(pipe: AndroidPipe, phase: String) {
        if (simultaneous) {
            coroutineScope {
                val upload = async { sendVolume(pipe) }
                val download = async { receiveVolume(pipe) }
                val uploadTime = upload.await()
                val downloadTime = download.await()
                reportTransfer(phase, "android_to_windows", uploadTime)
                reportTransfer(phase, "windows_to_android", downloadTime)
            }
        } else {
            reportTransfer(phase, "android_to_windows", sendVolume(pipe))
            reportTransfer(phase, "windows_to_android", receiveVolume(pipe))
        }
        pipe.write("PASS".encodeToByteArray())
        pipe.finish()
        val done = ByteArray(4)
        var offset = 0
        while (offset < done.size) {
            val count = pipe.readInto(done, offset)
            check(count > 0)
            offset += count
        }
        check(done.contentEquals("DONE".encodeToByteArray()) && pipe.read() == null)
        record("ROUND_OK phase=$phase")
    }

    private suspend fun sendVolume(pipe: AndroidPipe): Long {
        val buffer = ByteArray(SmokeProtocol.BUFFER_SIZE)
        val sentAt = SystemClock.elapsedRealtimeNanos()
        for (offset in 0 until SmokeProtocol.SIZE step buffer.size) {
            val count = minOf(buffer.size, SmokeProtocol.SIZE - offset)
            for (index in 0 until count) {
                buffer[index] = SmokeProtocol.pattern(index + offset, SmokeProtocol.UP_MULTIPLIER, SmokeProtocol.UP_OFFSET)
            }
            pipe.write(buffer, 0, count)
        }
        return SystemClock.elapsedRealtimeNanos() - sentAt
    }

    private suspend fun receiveVolume(pipe: AndroidPipe): Long {
        val buffer = ByteArray(SmokeProtocol.BUFFER_SIZE)
        val receivedAt = SystemClock.elapsedRealtimeNanos()
        var offset = 0
        while (offset < SmokeProtocol.SIZE) {
            val count = pipe.readInto(buffer, length = minOf(buffer.size, SmokeProtocol.SIZE - offset))
            check(count > 0)
            for (index in 0 until count) {
                check(buffer[index] == SmokeProtocol.pattern(index + offset, SmokeProtocol.DOWN_MULTIPLIER, SmokeProtocol.DOWN_OFFSET))
            }
            offset += count
        }
        return SystemClock.elapsedRealtimeNanos() - receivedAt
    }

    private fun reportTransfer(phase: String, direction: String, durationNanos: Long) {
        val elapsed = durationNanos.coerceAtLeast(1)
        val kbitPerSecond = SmokeProtocol.SIZE * 8L * 1_000_000 / elapsed
        val mode = if (simultaneous) " concurrency=simultaneous" else ""
        record("TRANSFER phase=$phase direction=$direction bytes=${SmokeProtocol.SIZE} elapsed_ms=${elapsed / 1_000_000} kbit_s=$kbitPerSecond$mode")
    }

    private fun record(line: String) {
        Log.i(TAG, line)
        status.append("$line\n")
    }

    private fun reportFailure(mode: String, failure: Exception) {
        val category = when (failure) {
            is SecurityException -> "permission_denied"
            is AndroidPeerException.UntrustedPeer -> "untrusted_peer"
            is AndroidPeerException.InvitationUnavailable -> "invitation_unavailable"
            is AndroidPeerException.Disconnected -> "disconnected"
            is AndroidPeerException.StoreInUse -> "store_in_use"
            is AndroidPeerException.Rejected -> "rejected"
            is SocketTimeoutException -> "timeout"
            is IOException -> "io_failure"
            is IllegalArgumentException -> "invalid_selection"
            is IllegalStateException -> "unexpected_state"
            else -> "sdk_failure"
        }
        record("${mode}_FAILED reason=${sanitizedName(failure.javaClass.simpleName)} category=$category")
        if (!debugBuild) return
        var current: Throwable? = failure
        repeat(3) {
            val cause = current ?: return
            val permissions = DIAGNOSTIC_PERMISSIONS.filter { cause.message.orEmpty().contains(it) }
            if (permissions.isNotEmpty()) {
                record("${mode}_PERMISSIONS " + permissions.joinToString(" ") {
                    "$it=${checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED}"
                })
            }
            cause.stackTrace.asSequence().filter {
                it.className.startsWith("io.peerconnection.") || it.className.startsWith("android.") ||
                    it.className.startsWith("com.android.") || it.className.startsWith("java.")
            }.take(8).forEach { frame ->
                record("${mode}_FRAME class=${sanitizedName(frame.className)} " +
                    "method=${sanitizedName(frame.methodName)} line=${frame.lineNumber}")
            }
            current = cause.cause
        }
    }

    private fun sanitizedName(value: String) = value.filter { it.isLetterOrDigit() || it in "._$<>" }.take(180)

    private companion object {
        const val TAG = "PCBT_SMOKE"
        const val TARGET = "PC-BT-TEST"
        const val PIPE = "bt-check-v1"
        const val PERMISSIONS = 17
        const val NATIVE_PERMISSIONS = 18
        val RFCOMM = AndroidLinkSelection(AndroidLinkMedium.CLASSIC_BLUETOOTH, AndroidLinkProtocol.RFCOMM)
        val SMOKE_SERVICE: UUID = UUID.fromString("194dfb29-3674-4556-a5f8-fe276b76860c")
        val DIAGNOSTIC_PERMISSIONS = listOf(
            Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION, Manifest.permission.ACCESS_WIFI_STATE,
            Manifest.permission.CHANGE_WIFI_STATE, Manifest.permission.NEARBY_WIFI_DEVICES,
            Manifest.permission.INTERNET, Manifest.permission.ACCESS_NETWORK_STATE,
            Manifest.permission.CHANGE_NETWORK_STATE, Manifest.permission.ACCESS_LOCAL_NETWORK,
        )

    }
}
