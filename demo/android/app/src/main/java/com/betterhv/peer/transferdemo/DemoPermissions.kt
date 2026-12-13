package com.betterhv.peer.transferdemo

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import com.betterhv.peer.android.AndroidHandoffNetwork
import com.betterhv.peer.android.TransportPermissions

internal object DemoPermissions {
    fun required(network: AndroidHandoffNetwork): List<String> = buildList {
        add(Manifest.permission.ACCESS_COARSE_LOCATION)
        add(Manifest.permission.ACCESS_FINE_LOCATION)
        if (Build.VERSION.SDK_INT >= 31) {
            add(Manifest.permission.BLUETOOTH_SCAN)
            add(Manifest.permission.BLUETOOTH_ADVERTISE)
            add(Manifest.permission.BLUETOOTH_CONNECT)
        }
        if (network == AndroidHandoffNetwork.P2P && Build.VERSION.SDK_INT >= 33) add(Manifest.permission.NEARBY_WIFI_DEVICES)
    }

    fun missing(context: Context, network: AndroidHandoffNetwork) =
        required(network).filter { context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }

    @SuppressLint("MissingPermission")
    fun bluetoothEnabled(context: Context): Boolean = runCatching {
        context.getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true
    }.getOrDefault(false)

    fun locationEnabled(context: Context): Boolean = context.getSystemService(LocationManager::class.java)?.isLocationEnabled == true

    fun mayHostGroup(context: Context): Boolean = missing(context, AndroidHandoffNetwork.P2P).isEmpty() &&
        TransportPermissions.missingHostPermissions(context).isEmpty() && locationEnabled(context)
}
