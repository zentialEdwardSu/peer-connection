package io.peerconnection.android

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

object TransportPermissions {
  /** Host apps targeting API 37+ should declare and request this before raw LAN access. */
  fun localNetworkRuntimePermissions(context: Context): Array<String> =
    if (Build.VERSION.SDK_INT >= 37 && context.applicationInfo.targetSdkVersion >= 37) {
      arrayOf(Manifest.permission.ACCESS_LOCAL_NETWORK)
    } else {
      emptyArray()
    }

  fun missingLocalNetworkPermissions(context: Context): Array<String> =
    missing(context, localNetworkRuntimePermissions(context))

  fun clientRuntimePermissions(): Array<String> = buildList {
    add(Manifest.permission.ACCESS_FINE_LOCATION)
    if (Build.VERSION.SDK_INT >= 31) {
      add(Manifest.permission.BLUETOOTH_SCAN)
      add(Manifest.permission.BLUETOOTH_CONNECT)
    }
    if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.NEARBY_WIFI_DEVICES)
  }.toTypedArray()

  fun hostRuntimePermissions(): Array<String> = buildList {
    add(Manifest.permission.ACCESS_FINE_LOCATION)
    if (Build.VERSION.SDK_INT >= 31) {
      add(Manifest.permission.BLUETOOTH_ADVERTISE)
      add(Manifest.permission.BLUETOOTH_CONNECT)
    }
    if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.NEARBY_WIFI_DEVICES)
  }.toTypedArray()

  /** Permissions for discovery in both Bluetooth roles and on the local network. */
  fun nearbyRuntimePermissions(context: Context): Array<String> =
    (clientRuntimePermissions() + hostRuntimePermissions() + localNetworkRuntimePermissions(context)).distinct().toTypedArray()

  fun missingClientPermissions(context: Context): Array<String> = missing(context, clientRuntimePermissions())

  fun missingHostPermissions(context: Context): Array<String> = missing(context, hostRuntimePermissions())

  fun hasAllClientPermissions(context: Context): Boolean = missingClientPermissions(context).isEmpty()

  fun hasAllHostPermissions(context: Context): Boolean = missingHostPermissions(context).isEmpty()

  private fun missing(context: Context, permissions: Array<String>): Array<String> = permissions.filter {
    context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED
  }.toTypedArray()
}

