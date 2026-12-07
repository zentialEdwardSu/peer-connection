package com.betterhv.transport.android

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiNetworkSpecifier
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.spi.WirelessAttempt
import com.betterhv.transport.core.spi.WirelessBinding
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

@SuppressLint("MissingPermission")
internal suspend fun openSpecifierLease(
  context: Context,
  attempt: WirelessAttempt,
  remote: InetAddress,
  ssid: ByteArray,
  passphrase: ByteArray,
  permission: () -> Boolean,
  released: () -> Unit,
): WirelessBinding {
  val manager = context.getSystemService(ConnectivityManager::class.java)
    ?: androidWirelessError(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Connectivity manager unavailable")
  val specifier = WifiNetworkSpecifier.Builder()
    .setSsid(ssid.decodeToString(throwOnInvalidSequence = true))
    .setWpa2Passphrase(passphrase.decodeToString(throwOnInvalidSequence = true))
    .build()
  val request = NetworkRequest.Builder()
    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
    .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    .setNetworkSpecifier(specifier)
    .build()
  val binding = SpecifierWirelessLease(manager, remote, permission, released)
  try {
    binding.checkPermission()
    if (binding.isLost) androidWirelessError(TransportErrorCode.ERROR_PENDING_APPROVAL, "Wi-Fi permission required")
    attempt.authorizeSideEffect()
    binding.open(attempt.remainingMillis) { manager.requestNetwork(request, binding.callback) }
    return binding
  } catch (failure: Throwable) {
    binding.close()
    throw failure
  }
}

private class SpecifierWirelessLease(
  manager: ConnectivityManager,
  private val remote: InetAddress,
  private val permission: () -> Boolean,
  private val released: () -> Unit,
) : AndroidWirelessLease(permission) {
  private val selection = StationSelection<Network>({ isLost }, ::invalidate)
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  override val ssid: ByteArray? get() = null
  override val passphrase: ByteArray? get() = null
  override val localAddress get() = checkNotNull(selection.bound).address
  override val interfaceIndex get() = checkNotNull(selection.bound).index

  val callback = object : ConnectivityManager.NetworkCallback() {
    override fun onAvailable(network: Network) = selection.select(network)

    override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
      val source = properties.linkAddresses.firstOrNull {
        !it.address.isLoopbackAddress && !it.address.isAnyLocalAddress &&
          samePrefix(it.address, remote, it.prefixLength)
      }?.address
      val index = runCatching { properties.interfaceName?.let { NetworkInterface.getByName(it)?.index } }.getOrNull()
        ?: 0
      selection.update(network, source, index)
    }

    override fun onLost(network: Network) = selection.lost(network)

    override fun onUnavailable() = selection.unavailable()
  }

  private val registration = StationRegistration(selection, scope, permission, ::close) {
    runCatching { manager.unregisterNetworkCallback(callback) }
  }

  suspend fun open(remainingMillis: Long, register: () -> Unit) = registration.open(remainingMillis, register)

  override fun newBoundSocket(): Socket {
    requireLive()
    val target = checkNotNull(selection.bound)
    return Socket().useOnFailure {
      target.network.bindSocket(this)
      bind(InetSocketAddress(target.address, 0))
    }
  }

  override fun newBoundListener(): ServerSocket =
    androidWirelessError(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "STA does not listen")

  override fun releaseResource() {
    try {
      registration.close()
    } finally {
      released()
    }
  }
}

internal class StationRegistration<T : Any>(
  private val selection: StationSelection<T>,
  private val scope: CoroutineScope,
  private val permission: () -> Boolean,
  private val closeLease: () -> Unit,
  private val unregister: () -> Unit,
) {
  private val attempted = AtomicBoolean()
  private val closed = AtomicBoolean()

  suspend fun open(remainingMillis: Long, register: () -> Unit) {
    if (!permission()) permissionError()
    attempted.set(true)
    register()
    scope.launch {
      while (permission()) delay(100)
      selection.revokePermission()
      closeLease()
    }
    withTimeoutOrNull(remainingMillis) { selection.awaitAddress() }
      ?: androidWirelessError(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, "Wi-Fi network request timed out")
    if (!permission()) permissionError()
    if (selection.isClosed()) {
      androidWirelessError(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Wi-Fi network lost")
    }
  }

  fun close() {
    if (!closed.compareAndSet(false, true)) return
    selection.close()
    scope.cancel()
    if (attempted.get()) unregister()
  }

  private fun permissionError(): Nothing =
    androidWirelessError(TransportErrorCode.ERROR_PENDING_APPROVAL, "Wi-Fi permission required")
}

/** Correlates delayed framework callbacks with the one Network selected by this request. */
internal class StationSelection<T : Any>(
  private val isLost: () -> Boolean,
  private val invalidate: () -> Unit,
) {
  internal class Bound<T>(val network: T, val address: InetAddress, val index: Int)
  private val available = CompletableDeferred<Bound<T>>()
  private var selected: T? = null
  @Volatile var bound: Bound<T>? = null
    private set

  @Synchronized
  fun select(network: T) {
    if (!isLost() && selected == null) selected = network
  }

  @Synchronized
  fun update(network: T, source: InetAddress?, index: Int) {
    if (isLost() || network != selected) return
    val previous = bound
    if (previous != null) {
      if (source != previous.address || index != previous.index) lost(network)
    } else if (source != null && index > 0) {
      val selected = Bound(network, source, index)
      bound = selected
      available.complete(selected)
    }
  }

  @Synchronized
  fun lost(network: T) {
    if (network == selected) fail(TransportErrorCode.ERROR_CONNECTION_REFUSED)
  }

  @Synchronized
  fun unavailable() = fail(TransportErrorCode.ERROR_PENDING_APPROVAL)

  @Synchronized
  fun revokePermission() = fail(TransportErrorCode.ERROR_PENDING_APPROVAL)

  fun isClosed() = isLost()

  private fun fail(code: TransportErrorCode) {
    if (isLost()) return
    invalidate()
    available.completeExceptionally(TransportException(code, "Requested Wi-Fi network unavailable"))
  }

  suspend fun awaitAddress(): InetAddress = available.await().address

  @Synchronized
  fun close() {
    invalidate()
    available.cancel()
  }
}

internal fun samePrefix(first: InetAddress, second: InetAddress, prefix: Int): Boolean {
  val local = first.address
  val peer = second.address
  if (local.size != peer.size || prefix !in 1..local.size * 8) return false
  val whole = prefix / 8
  for (i in 0 until whole) if (local[i] != peer[i]) return false
  val remaining = prefix % 8
  return remaining == 0 || ((local[whole].toInt() xor peer[whole].toInt()) and (0xFF shl (8 - remaining))) == 0
}
