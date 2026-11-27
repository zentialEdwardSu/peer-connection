package com.betterhv.transport.android

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

object TransportPermissions {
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

  fun missingClientPermissions(context: Context): Array<String> = missing(context, clientRuntimePermissions())

  fun missingHostPermissions(context: Context): Array<String> = missing(context, hostRuntimePermissions())

  fun hasAllClientPermissions(context: Context): Boolean = missingClientPermissions(context).isEmpty()

  fun hasAllHostPermissions(context: Context): Boolean = missingHostPermissions(context).isEmpty()

  private fun missing(context: Context, permissions: Array<String>): Array<String> = permissions.filter {
    ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
  }.toTypedArray()
}
