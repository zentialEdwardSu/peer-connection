package io.peerconnection.bluetoothsmoke

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build

/** Read-only bond observation. This address is never handed to the SDK or a Bluetooth socket. */
@SuppressLint("MissingPermission")
internal class SystemBondProbe(
    private val context: Context,
    private val address: String,
    private val transition: (String) -> Unit = {},
    private val rejected: (String) -> Unit = {},
) : AutoCloseable {
    private var bonding = false
    private var registered = false
    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            @Suppress("DEPRECATION")
            val device = intent.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE) ?: return
            val matches = try {
                device.address.equals(address, ignoreCase = true)
            } catch (_: SecurityException) {
                rejected("BondObservationUnavailable")
                return
            }
            if (!matches) return
            when (intent.action) {
                BluetoothDevice.ACTION_PAIRING_REQUEST -> rejected("SystemPairingRequested")
                BluetoothDevice.ACTION_BOND_STATE_CHANGED -> {
                    val state = intent.getIntExtra(BluetoothDevice.EXTRA_BOND_STATE, BluetoothDevice.ERROR)
                    when (state) {
                        BluetoothDevice.BOND_BONDING -> {
                            bonding = true
                            transition("bonding")
                        }
                        BluetoothDevice.BOND_NONE -> {
                            bonding = false
                            transition("unbonded")
                        }
                        BluetoothDevice.BOND_BONDED -> {
                            bonding = false
                            transition("bonded")
                            rejected("UnexpectedSystemBond")
                        }
                    }
                }
            }
        }
    }

    fun start() {
        val filter = IntentFilter().apply {
            addAction(BluetoothDevice.ACTION_PAIRING_REQUEST)
            addAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED)
        }
        if (Build.VERSION.SDK_INT >= 33) context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
        else context.registerReceiver(receiver, filter)
        registered = true
    }

    fun state(): String {
        val adapter = checkNotNull(context.getSystemService(BluetoothManager::class.java)?.adapter)
        check(adapter.isEnabled)
        if (bonding) return "bonding"
        // Treat any system bond on this address as failure, including on Android
        // versions that do not expose separate Classic and LE bond records.
        return if (adapter.bondedDevices.any { it.address.equals(address, ignoreCase = true) }) "bonded" else "unbonded"
    }

    override fun close() {
        if (registered) {
            registered = false
            context.unregisterReceiver(receiver)
        }
    }
}
