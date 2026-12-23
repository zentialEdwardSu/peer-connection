package io.peerconnection.transferdemo

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import io.peerconnection.android.TransportPermissions
import java.net.Inet4Address

internal object DemoPermissions {
    fun missing(context: Context): List<String> =
        (TransportPermissions.nearbyRuntimePermissions(context).toList() + Manifest.permission.ACCESS_COARSE_LOCATION)
            .distinct().filter { context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }

    private fun blePermissions(context: Context): Boolean {
        val required = buildList {
            add(Manifest.permission.ACCESS_FINE_LOCATION)
            if (Build.VERSION.SDK_INT >= 31) {
                add(Manifest.permission.BLUETOOTH_SCAN)
                add(Manifest.permission.BLUETOOTH_ADVERTISE)
                add(Manifest.permission.BLUETOOTH_CONNECT)
            }
        }
        return required.all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }
    }

    @SuppressLint("MissingPermission")
    fun bluetoothEnabled(context: Context): Boolean = runCatching {
        context.getSystemService(BluetoothManager::class.java)?.adapter?.isEnabled == true
    }.getOrDefault(false)

    fun locationEnabled(context: Context): Boolean = context.getSystemService(LocationManager::class.java)?.isLocationEnabled == true

    fun canBle(context: Context) = blePermissions(context) && bluetoothEnabled(context) && locationEnabled(context)

    fun mayHostGroup(context: Context): Boolean = canBle(context) &&
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT) &&
        TransportPermissions.missingHostPermissions(context).isEmpty() &&
        TransportPermissions.missingClientPermissions(context).isEmpty()

    @Suppress("DEPRECATION")
    fun lanAddress(context: Context): Inet4Address? = runCatching {
        if (TransportPermissions.missingLocalNetworkPermissions(context).isNotEmpty()) return null
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val routes = manager.allNetworks.mapNotNull { network ->
            val caps = manager.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                return@mapNotNull null
            val links = manager.getLinkProperties(network) ?: return@mapNotNull null
            val address = links.linkAddresses.singleOrNull {
                it.address is Inet4Address && it.prefixLength in 1..32
            }?.address as? Inet4Address ?: return@mapNotNull null
            network to address
        }
        routes.singleOrNull()?.second ?: routes.singleOrNull { it.first == manager.activeNetwork }?.second
    }.getOrNull()

    fun canDiscover(context: Context): Boolean = lanAddress(context) != null || mayHostGroup(context)
}
