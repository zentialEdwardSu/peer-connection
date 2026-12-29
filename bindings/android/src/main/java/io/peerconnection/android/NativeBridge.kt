package io.peerconnection.android

// A Kotlin client loads the standalone library. A Rust host already links the
// JNI exports into its own library. Never mix two handle tables in one process.
internal object NativeLibrary {
  private var loaded: String? = null

  @Synchronized fun load(name: String? = null) {
    val library = name ?: loaded ?: "peer_platform_android"
    require(library.isNotBlank() && '/' !in library && '\\' !in library)
    if (loaded == null) {
      System.loadLibrary(library)
      loaded = library
    }
    check(loaded == library) { "The Android SDK is already bound to another native library" }
  }
}

internal object NativeBridge {
  init { NativeLibrary.load() }

  @JvmStatic external fun open(directory: String, platform: AndroidPlatform, flags: Int): Long
  @JvmStatic external fun close(handle: Long)
  @JvmStatic external fun schedulePreparation(handle: Long, request: Long, timeout: Long): Long
  @JvmStatic external fun prepare(handle: Long, request: Long, generation: Long, role: Int, remote: ByteArray?, ssid: ByteArray?,
    password: ByteArray?, frequencyMhz: Int): Long
  @JvmStatic external fun cancelPreparation(handle: Long, request: Long, generation: Long)
  @JvmStatic external fun leaseDetails(handle: Long): AndroidLeaseDetails
  @JvmStatic external fun host(handle: Long, endpoint: String, quic: Boolean): Long
  @JvmStatic external fun hostAddress(handle: Long, quic: Boolean): String?
  @JvmStatic external fun invite(handle: Long): String
  @JvmStatic external fun closeInvitation(handle: Long)
  @JvmStatic external fun enableDiscovery(handle: Long, endpoint: String): String
  @JvmStatic external fun discover(handle: Long, endpoint: String, timeout: Long): Array<String>
  @JvmStatic fun accept(handle: Long, timeout: Long) = acceptOperation(handle, timeout, 0)
  @JvmStatic external fun acceptOperation(handle: Long, timeout: Long, operation: Long): Long
  @JvmStatic external fun peerId(handle: Long, remote: Boolean): ByteArray
  @JvmStatic fun pair(handle: Long, endpoint: String, code: String) = pairOperation(handle, endpoint, code, 0)
  @JvmStatic external fun pairOperation(handle: Long, endpoint: String, code: String, operation: Long): Long
  @JvmStatic fun connect(handle: Long, endpoint: String, expected: ByteArray, policy: Int) =
    connectOperation(handle, endpoint, expected, policy, 0)
  @JvmStatic external fun connectOperation(handle: Long, endpoint: String, expected: ByteArray, policy: Int,
    operation: Long): Long
  @JvmStatic external fun revoke(handle: Long, expected: ByteArray): Boolean
  @JvmStatic external fun beginOperation(handle: Long): Long
  @JvmStatic fun call(handle: Long, data: ByteArray, timeout: Long) = callOperation(handle, data, timeout, 0)
  @JvmStatic external fun callOperation(handle: Long, data: ByteArray, timeout: Long, operation: Long): ByteArray
  @JvmStatic fun notify(handle: Long, data: ByteArray) = notifyOperation(handle, data, 0)
  @JvmStatic external fun notifyOperation(handle: Long, data: ByteArray, operation: Long)
  @JvmStatic fun poll(handle: Long, timeout: Long) = pollOperation(handle, timeout, 0)
  @JvmStatic external fun pollOperation(handle: Long, timeout: Long, operation: Long): NativePeerEvent?
  @JvmStatic external fun reply(handle: Long, data: ByteArray)
  @JvmStatic fun openPipe(handle: Long, name: String, timeout: Long) = openPipeOperation(handle, name, timeout, 0)
  @JvmStatic external fun openPipeOperation(handle: Long, name: String, timeout: Long, operation: Long): Long
  @JvmStatic external fun acceptPipe(handle: Long): Long
  @JvmStatic external fun rejectPipe(handle: Long, code: Int, message: String)
  @JvmStatic external fun pipeCarrier(handle: Long): Int
  @JvmStatic fun readPipe(handle: Long, timeout: Long) = readPipeOperation(handle, timeout, 0)
  @JvmStatic external fun readPipeOperation(handle: Long, timeout: Long, operation: Long): ByteArray?
  @JvmStatic fun readPipeInto(handle: Long, data: ByteArray, offset: Int, length: Int, timeout: Long) =
    readPipeIntoOperation(handle, data, offset, length, timeout, 0)
  @JvmStatic external fun readPipeIntoOperation(handle: Long, data: ByteArray, offset: Int, length: Int, timeout: Long,
    operation: Long): Int
  @JvmStatic external fun writePipe(handle: Long, data: ByteArray, offset: Int, length: Int, timeout: Long)
  @JvmStatic external fun finishPipe(handle: Long, timeout: Long)

  @JvmStatic external fun approved(handle: Long, id: Long, generation: Long, approved: Boolean)
  @JvmStatic external fun authorizeWireless(handle: Long, id: Long, generation: Long): Boolean
  @JvmStatic external fun wirelessReady(handle: Long, id: Long, generation: Long, ip: ByteArray,
    ifIndex: Int, network: Long, frequencyMhz: Int, prefixLength: Int, remote: ByteArray?,
    ssid: ByteArray?, password: ByteArray?): Boolean
  @JvmStatic external fun wirelessFailed(handle: Long, id: Long, generation: Long, reason: Int)
  @JvmStatic external fun wirelessLost(handle: Long, id: Long, generation: Long)

  @JvmStatic external fun bleStart(handle: Long, generation: Long, role: Int, hint: ByteArray?)
  @JvmStatic external fun bleConnect(handle: Long, generation: Long, candidate: Long)
  @JvmStatic external fun bleStop(handle: Long, generation: Long)
  @JvmStatic external fun bleWrite(handle: Long, generation: Long, link: Long, data: ByteArray)
  @JvmStatic external fun bleDisconnect(handle: Long, generation: Long, link: Long)
  @JvmStatic external fun bleEvent(handle: Long, generation: Long, type: Int, id: Long, data: ByteArray?,
    extra: ByteArray?, value: Int, flag: Int): Boolean
  @JvmStatic external fun pollBle(handle: Long, timeout: Long): AndroidBleEvent?

  @JvmStatic external fun pairedPeers(handle: Long): Array<AndroidPairedPeer>
  @JvmStatic external fun startDiscovery(handle: Long, p2p: Boolean, pair: Boolean, resume: Boolean): NativeDiscoveryStart
  @JvmStatic external fun nearbyLanLost(token: Long)
  @JvmStatic external fun startNearby(handle: Long, ble: Boolean, udp: Boolean, source: ByteArray?, prefix: Int,
    index: Int, network: Long, watcher: NativeNearbyLan?, pairing: NativeNearbyPairing?, bluetooth: ByteArray?, timeout: Long): Long
  @JvmStatic external fun startNearbyConfigured(handle: Long, ble: Boolean, udp: Boolean, source: ByteArray?, prefix: Int,
    index: Int, network: Long, watcher: NativeNearbyLan?, pairing: NativeNearbyPairing?, bluetooth: ByteArray?, timeout: Long,
    deviceName: ByteArray?, foreground: Boolean): Long
  @JvmStatic external fun pollNearby(handle: Long, timeout: Long, operation: Long): NativeNearbyEvent?
  @JvmStatic external fun shutdownNearby(handle: Long)
  @JvmStatic external fun connectNearby(handle: Long, round: Long, row: Long, operation: Long): Long
  @JvmStatic external fun startNearbyWithPaths(handle: Long, ble: Boolean, udp: Boolean, classic: Boolean,
    source: ByteArray?, prefix: Int, index: Int, network: Long, watcher: NativeNearbyLan?, pairing: NativeNearbyPairing?,
    bluetooth: ByteArray?, timeout: Long, deviceName: ByteArray?, foreground: Boolean, bluetoothOnly: Boolean,
    fallbacks: IntArray, heartbeat: Long, stall: Long, recovery: Long): Long
  @JvmStatic external fun setNearbySources(handle: Long, ble: Boolean, udp: Boolean, classic: Boolean, operation: Long)
  @JvmStatic external fun nearbySourceStatuses(handle: Long): Array<NativeDiscoverySourceStatus>
  @JvmStatic external fun connectNearbyVia(handle: Long, round: Long, row: Long, selection: Int, operation: Long): Long
  @JvmStatic external fun connectClassicPinned(handle: Long, round: Long, row: Long, peer: ByteArray, operation: Long): Long
  @JvmStatic external fun publishClassic(handle: Long, bluetooth: ByteArray?, timeout: Long, bluetoothOnly: Boolean,
    fallbacks: IntArray, heartbeat: Long, stall: Long, recovery: Long, operation: Long): Long
  @JvmStatic external fun classicInvitation(handle: Long): ByteArray
  @JvmStatic external fun acceptClassic(handle: Long, operation: Long): Long
  @JvmStatic external fun peerLink(handle: Long): Int
  @JvmStatic external fun supportsLinkChanges(handle: Long): Boolean
  @JvmStatic external fun peerCandidates(handle: Long, previous: IntArray?, timeout: Long, operation: Long): IntArray?
  @JvmStatic external fun upgradePeer(handle: Long, selection: Int, operation: Long)
  @JvmStatic external fun pollDiscoveryOperation(handle: Long, timeout: Long, operation: Long): NativeDiscoveryEvent?
  @JvmStatic fun pollDiscovery(handle: Long, timeout: Long) = pollDiscoveryOperation(handle, timeout, 0L)
  @JvmStatic external fun maintainDiscovery(handle: Long): ByteArray?
  @JvmStatic external fun updateDiscovery(handle: Long, rotate: Boolean, page: Int, target: Int, pinned: ByteArray?): ByteArray
  @JvmStatic external fun selectDiscovery(handle: Long, incoming: Boolean, id: Long, hint: ByteArray?): NativeDiscoverySelection
  @JvmStatic external fun shutdownDiscovery(handle: Long)
  @JvmStatic external fun scheduleHandoff(handle: Long, selection: Long, timeout: Long): Long
  @JvmStatic external fun cancelHandoff(handle: Long)
  @JvmStatic external fun provideHandoffInvitation(handle: Long, allowed: Boolean, input: ByteArray?): Boolean
  @JvmStatic external fun establishHandoff(handle: Long, mode: Int, peer: ByteArray?, source: ByteArray?,
    prefix: Int, index: Int, network: Long, port: Int, callback: NativeHandoffCallbacks): NativeHandoffResult
  @JvmStatic external fun shutdownHandoff(handle: Long)
}

internal data class NativePeerEvent(val kind: Int, val token: Long, val payload: ByteArray?, val name: String?)
