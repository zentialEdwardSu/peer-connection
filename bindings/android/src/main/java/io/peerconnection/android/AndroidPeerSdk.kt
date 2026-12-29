package io.peerconnection.android

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** Credentials and interface details for a prepared Android Wi-Fi lease. Keep credentials private. */
class AndroidLeaseDetails internal constructor(
  val localAddress: String,
  val interfaceIndex: Int,
  val ssid: ByteArray?,
  val passphrase: ByteArray?,
) {
  fun endpoint(port: Int): InetSocketAddress {
    val ip = InetAddress.getByName(localAddress)
    val scoped = if (ip is Inet6Address && ip.isLinkLocalAddress) {
      Inet6Address.getByAddress(null, ip.address, interfaceIndex)
    } else ip
    return InetSocketAddress(scoped, port)
  }
}

@JvmInline value class AndroidBleGeneration(val value: Long)
@JvmInline value class AndroidBleCandidateId(val value: Long)
@JvmInline value class AndroidBleLinkId(val value: Long)
enum class AndroidBleFailure { UNSUPPORTED, PERMISSION_DENIED, UNAVAILABLE, OVERFLOW, PLATFORM }

class AndroidBleCandidate internal constructor(
  val id: AndroidBleCandidateId,
  val serviceData: ByteArray?,
  val manufacturerData: ByteArray?,
  val rssi: Int?,
  val connectable: Boolean?,
)

/** An owned BLE callback delivered by the Rust platform queue. */
class AndroidBleEvent internal constructor(
  type: Int,
  generation: Long,
  id: Long,
  val data: ByteArray?,
  extra: ByteArray?,
  value: Int,
  flag: Int,
) {
  enum class Kind { STARTED, CANDIDATE_FOUND, LINK_READY, MTU_CHANGED, RECORD_RECEIVED, LINK_CLOSED, FAILED, STOPPED }
  val kind: Kind = Kind.entries[type]
  val generation = AndroidBleGeneration(generation)
  val link = id.takeIf { it != 0L && kind != Kind.CANDIDATE_FOUND }?.let(::AndroidBleLinkId)
  val mtu = value.takeIf { kind == Kind.LINK_READY || kind == Kind.MTU_CHANGED }
  val readyWithoutHint = kind == Kind.STARTED && flag == 1
  val failure = value.takeIf { kind == Kind.FAILED }?.let { AndroidBleFailure.entries[it] }
  val candidate = if (kind == Kind.CANDIDATE_FOUND) AndroidBleCandidate(
    AndroidBleCandidateId(id), data, extra, value.takeUnless { it == Int.MIN_VALUE },
    when (flag) { 0 -> false; 1 -> true; else -> null },
  ) else null
}

sealed interface AndroidPeerEvent : AutoCloseable {
  data class Notification(val data: ByteArray) : AndroidPeerEvent {
    override fun equals(other: Any?) = other is Notification && data.contentEquals(other.data)
    override fun hashCode() = data.contentHashCode()
    override fun close() = Unit
  }

  data object Disconnected : AndroidPeerEvent {
    override fun close() = Unit
  }

  class Call internal constructor(handle: Long, val data: ByteArray) : AndroidHandle(handle), AndroidPeerEvent {
    suspend fun reply(response: ByteArray) = consume { NativeBridge.reply(it, response) }
  }

  class PipeRequest internal constructor(handle: Long, val name: String) : AndroidHandle(handle), AndroidPeerEvent {
    suspend fun accept() = ownedIo { consumeNow { AndroidPipe(NativeBridge.acceptPipe(it)) } }

    /** Rejects this request with a reason visible to the peer. Consumes the request. */
    suspend fun reject(code: Int, message: String) {
      require(code in 0..65535) { "Pipe rejection code must be 0–65535" }
      consume { NativeBridge.rejectPipe(it, code, message) }
    }
  }
}

/** Carrier requirements for a pinned V5 connection. */
enum class AndroidTransportPolicy(internal val nativeValue: Int) {
  AUTO(0),
  TCP_ONLY(1),
  QUIC_ONLY(2),
}

/** Application-facing V5 runtime with Android-owned platform adapters. */
class AndroidPeerSdk private constructor(
  handle: Long,
  private val handoff: AndroidHandoffEnvironment? = null,
  private val nearbyContext: Context? = null,
  internal val canJoinGroup: Boolean = false,
  private val bluetoothOnly: Boolean = false,
) : AndroidHandle(handle) {
  suspend fun peerId(): ByteArray = io { NativeBridge.peerId(it, false) }

  suspend fun pairedPeers(): List<AndroidPairedPeer> = io { NativeBridge.pairedPeers(it).asList() }

  /** Awaits cleanup of a live handoff before closing this SDK. */
  suspend fun shutdown(): Unit = withContext(NonCancellable + Dispatchers.IO) {
    try {
      handoff?.shutdown()
    } finally {
      close()
    }
  }

  /** A discovery session is consumed when a link is selected. */
  suspend fun startDiscovery(network: AndroidHandoffNetwork, pair: Boolean = true, resume: Boolean = true): AndroidDiscoverySession {
    checkNotNull(handoff) { "Open the SDK for handoff before starting discovery" }
    require(pair || resume) { "Discovery requires an authentication method" }
    return ioOwned {
      AndroidDiscoverySession(NativeBridge.startDiscovery(it, network == AndroidHandoffNetwork.P2P, pair, resume), network, this, pair)
    }
  }

  /** Establishes a live session. The request deadline includes delivery of stage callbacks. */
  suspend fun establishHandoff(request: AndroidHandoffRequest, onStage: suspend (AndroidHandoffStage) -> Unit = {}): AndroidHandoffSession =
    checkNotNull(handoff) { "Open the SDK for handoff before using a selected discovery link" }
      .establish(liveHandle(), request, onStage)

  suspend fun revoke(peerId: ByteArray): Boolean = io { NativeBridge.revoke(it, peerId) }

  suspend fun host(
    endpoint: InetSocketAddress,
    enableQuic: Boolean = true,
  ): AndroidPeerHost = ioOwned { AndroidPeerHost(NativeBridge.host(it, endpoint.numeric(), enableQuic)) }

  /** Performs V5 invitation pairing over the selected scope and persists the authenticated pin. */
  suspend fun pair(endpoint: InetSocketAddress, code: String): AndroidPeer =
    ownedOperationIo { sdk, operation -> AndroidPeer(NativeBridge.pairOperation(sdk, endpoint.numeric(), code, operation)) }

  /** Opens a V5 session with the pinned peer, preferring QUIC where available. */
  suspend fun connect(
    endpoint: InetSocketAddress,
    peerId: ByteArray,
    policy: AndroidTransportPolicy = AndroidTransportPolicy.AUTO,
  ): AndroidPeer =
    ownedOperationIo { sdk, operation ->
      AndroidPeer(NativeBridge.connectOperation(sdk, endpoint.numeric(), peerId, policy.nativeValue, operation))
    }

  /** Opens the explicitly requested carrier. */
  suspend fun connect(endpoint: InetSocketAddress, peerId: ByteArray, quic: Boolean): AndroidPeer =
    connect(endpoint, peerId, if (quic) AndroidTransportPolicy.QUIC_ONLY else AndroidTransportPolicy.TCP_ONLY)

  /** Returns unverified LAN announcements for callers to select and authenticate. */
  suspend fun discover(target: InetSocketAddress, timeoutMillis: Long = 1_000): List<String> =
    io { NativeBridge.discover(it, target.numeric(), timeoutMillis).asList() }

  /** Starts a nearby picker. The Wi-Fi address is optional when one local route is unambiguous. */
  suspend fun startNearbyDiscovery(
    options: AndroidDiscoveryOptions = AndroidDiscoveryOptions(udp = !bluetoothOnly),
    lanSource: Inet4Address? = null,
    pairing: AndroidNearbyPairing? = null,
    timeoutMillis: Long = 120_000,
    bluetooth: AndroidNearbyBluetooth? = null,
    deviceName: String? = null,
    foreground: Boolean = true,
  ): AndroidNearbyDiscovery = startNearbyDiscovery(
    AndroidSessionOptions(bluetoothOnly = bluetoothOnly), options, lanSource, pairing, timeoutMillis, bluetooth, deviceName, foreground,
  )

  /** Starts independent discovery sources with the provided session recovery settings. */
  suspend fun startNearbyDiscovery(
    session: AndroidSessionOptions,
    options: AndroidDiscoveryOptions = AndroidDiscoveryOptions(udp = !session.bluetoothOnly),
    lanSource: Inet4Address? = null,
    pairing: AndroidNearbyPairing? = null,
    timeoutMillis: Long = 120_000,
    bluetooth: AndroidNearbyBluetooth? = null,
    deviceName: String? = null,
    foreground: Boolean = true,
  ): AndroidNearbyDiscovery = ioOwned { handle ->
    require(!bluetoothOnly || session.bluetoothOnly) { "Bluetooth-only SDK requires Bluetooth-only session options" }
    require(timeoutMillis in 1..120_000) { "Connection timeout must be 1–120000 ms" }
    require(!session.bluetoothOnly || !options.udp) { "Disable UDP discovery for Bluetooth-only sessions" }
    val name = deviceName?.encodeToByteArray()
    require(name == null || name.size in 1..48) { "Device name must be 1–48 UTF-8 bytes" }
    val context = checkNotNull(nearbyContext) { "Start nearby discovery from the main SDK" }
    val watcher = if (!session.bluetoothOnly &&
      TransportPermissions.missingLocalNetworkPermissions(context).isEmpty()) {
      NativeNearbyLan.open(context, lanSource)
    } else null
    val route = watcher?.route
    val callbacks = pairing?.takeIf { foreground }?.let(::NativeNearbyPairing)
    try {
      val timing = session.timing
      AndroidNearbyDiscovery(NativeBridge.startNearbyWithPaths(
        handle, options.ble, options.udp, options.classic, route?.source?.address,
        route?.prefix ?: 0, route?.index ?: 0, route?.network?.networkHandle ?: 0, watcher, callbacks,
        bluetooth?.encode(), timeoutMillis, name, foreground, session.bluetoothOnly, session.encodeFallbacks(),
        timing.heartbeatIntervalMillis, timing.stallTimeoutMillis, timing.recoveryTimeoutMillis,
      ))
    } catch (failure: Throwable) {
      watcher?.close()
      callbacks?.close()
      throw failure
    }
  }

  /** Compatibility overload for [startNearbyDiscovery]. */
  suspend fun discover(
    options: AndroidDiscoveryOptions = AndroidDiscoveryOptions(udp = !bluetoothOnly),
    lanSource: Inet4Address? = null,
    pairing: AndroidNearbyPairing? = null,
    timeoutMillis: Long = 120_000,
    bluetooth: AndroidNearbyBluetooth? = null,
    deviceName: String? = null,
    foreground: Boolean = true,
  ): AndroidNearbyDiscovery = startNearbyDiscovery(options, lanSource, pairing, timeoutMillis, bluetooth, deviceName, foreground)

  /**
   * Publishes the Classic Bluetooth service until the host closes or an accept consumes it.
   * The application controls Android radio discoverability and invitation consent.
   */
  suspend fun publishClassic(
    session: AndroidSessionOptions = AndroidSessionOptions(bluetoothOnly = true),
    timeoutMillis: Long = 120_000,
    bluetooth: AndroidNearbyBluetooth? = null,
  ): AndroidClassicHost = ownedOperationIo { handle, operation ->
    require(!bluetoothOnly || session.bluetoothOnly) { "Bluetooth-only SDK requires Bluetooth-only session options" }
    require(timeoutMillis in 1..120_000) { "Connection timeout must be 1–120000 ms" }
    val timing = session.timing
    AndroidClassicHost(NativeBridge.publishClassic(handle, bluetooth?.encode(), timeoutMillis, session.bluetoothOnly,
      session.encodeFallbacks(), timing.heartbeatIntervalMillis, timing.stallTimeoutMillis, timing.recoveryTimeoutMillis,
      operation))
  }

  suspend fun leaseDetails(): AndroidLeaseDetails = io(NativeBridge::leaseDetails)

  /**
   * Creates a scoped SDK. Calls to host, pair or connect on it use sockets bound to the
   * selected Android group or station network. Closing the scoped SDK releases the network.
   */
  @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
  @Suppress("DEPRECATION")
  suspend fun prepareWireless(
    role: AndroidWifiRole,
    remote: InetAddress? = null,
    ssid: ByteArray? = null,
    passphrase: ByteArray? = null,
    timeoutMillis: Long = 90_000,
    frequencyMhz: Int? = null,
  ): AndroidPeerSdk = suspendCancellableCoroutine { continuation ->
    require(if (role == AndroidWifiRole.GROUP_CLIENT) frequencyMhz != null && frequencyMhz in 1..7125 else frequencyMhz == null) {
      "Only GROUP_CLIENT requires an authenticated operating frequency"
    }
    val owner = liveHandle()
    val id = wirelessRequestIds.incrementAndGet()
    val generation = NativeBridge.schedulePreparation(owner, id, timeoutMillis)
    continuation.invokeOnCancellation { NativeBridge.cancelPreparation(owner, id, generation) }
    val network = ssid?.copyOf()
    val password = passphrase?.copyOf()
    CoroutineScope(Dispatchers.IO).launch {
      try {
        val scope = AndroidPeerSdk(NativeBridge.prepare(owner, id, generation, role.ordinal, remote?.address, network, password, frequencyMhz ?: 0))
        continuation.resume(scope) { _, value, _ -> value.close() }
      } catch (failure: Throwable) {
        continuation.resumeWithException(failure)
      } finally {
        password?.fill(0)
        NativeBridge.cancelPreparation(owner, id, generation)
      }
    }
  }

  /** Use a strictly increasing generation for each scan or advertising activity. */
  suspend fun startBle(role: AndroidBleRole, generation: AndroidBleGeneration, hint: ByteArray? = null) =
    io { NativeBridge.bleStart(it, generation.value, role.ordinal, hint) }

  suspend fun connectBle(generation: AndroidBleGeneration, candidate: AndroidBleCandidateId) =
    io { NativeBridge.bleConnect(it, generation.value, candidate.value) }

  suspend fun sendBle(generation: AndroidBleGeneration, link: AndroidBleLinkId, bytes: ByteArray) =
    io { NativeBridge.bleWrite(it, generation.value, link.value, bytes) }

  suspend fun disconnectBle(generation: AndroidBleGeneration, link: AndroidBleLinkId) =
    io { NativeBridge.bleDisconnect(it, generation.value, link.value) }

  suspend fun nextBleEvent(timeoutMillis: Long = 1_000): AndroidBleEvent? =
    io { NativeBridge.pollBle(it, timeoutMillis) }

  suspend fun stopBle(generation: AndroidBleGeneration) =
    io { NativeBridge.bleStop(it, generation.value) }

  companion object {
    private val wirelessRequestIds = AtomicLong()
    private const val LEGACY_BLE = 32
    private const val DUAL_DISCOVERY = 16

    private fun defaultDirectory(context: Context): File {
      val current = File(context.noBackupFilesDir, "peer-v5")
      val previous = File(context.noBackupFilesDir, "peer-demo-v1")
      return if (!current.exists() && previous.isDirectory) previous else current
    }

    /** Opens a Bluetooth-only SDK without initializing Android LAN or Wi-Fi Direct adapters. */
    suspend fun openBluetoothOnly(
      context: Context,
      directory: File? = null,
      wrappingKeyAlias: String = DEFAULT_WRAPPING_KEY_ALIAS,
    ): AndroidPeerSdk = ownedIo {
      val adapter = AndroidPlatform.bluetoothOnly(context, wrappingKeyAlias)
      try {
        val handle = NativeBridge.open((directory ?: defaultDirectory(context)).absolutePath, adapter,
          DUAL_DISCOVERY or LEGACY_BLE)
        AndroidPeerSdk(handle, nearbyContext = context.applicationContext, bluetoothOnly = true)
      } catch (failure: Throwable) {
        adapter.close()
        throw failure
      }
    }

    /** Compatibility entry point. Pass an explicit directory if both identities exist. */
    suspend fun openForHandoff(
      context: Context,
      directory: File? = null,
      wrappingKeyAlias: String = DEFAULT_WRAPPING_KEY_ALIAS,
      verifiedWifiRoles: Set<AndroidWifiRole> = emptySet(),
      goNetworkNameLabel: String? = null,
      consent: suspend (WirelessApproval) -> Boolean = { false },
    ): AndroidPeerSdk = open(context, directory, wrappingKeyAlias, verifiedWifiRoles, goNetworkNameLabel, consent)

    /**
     * Opens one SDK in app-private storage. The consent handler runs on the main thread,
     * receives the exact request ID and generation, and can await Android permission UI.
     * Only supply roles verified on the intended hardware.
     */
    suspend fun open(
      context: Context,
      directory: File? = null,
      wrappingKeyAlias: String = DEFAULT_WRAPPING_KEY_ALIAS,
      verifiedWifiRoles: Set<AndroidWifiRole> = emptySet(),
      consent: suspend (WirelessApproval) -> Boolean = { false },
    ): AndroidPeerSdk = open(context, directory, wrappingKeyAlias, verifiedWifiRoles,
      goNetworkNameLabel = null, consent = consent)

    /**
     * Opens one SDK with an optional label for Android Wi-Fi Direct groups it hosts.
     * The label accepts 1 to 13 ASCII letters, digits, underscores, or hyphens.
     */
    suspend fun open(
      context: Context,
      directory: File? = null,
      wrappingKeyAlias: String = DEFAULT_WRAPPING_KEY_ALIAS,
      verifiedWifiRoles: Set<AndroidWifiRole> = emptySet(),
      goNetworkNameLabel: String?,
      consent: suspend (WirelessApproval) -> Boolean = { false },
    ): AndroidPeerSdk = ownedIo {
      val adapter = AndroidPlatform.nearby(context, wrappingKeyAlias, goNetworkNameLabel, consent)
      try {
        val configured = verifiedWifiRoles.fold(0) { mask, role -> mask or role.capabilityFlag }
        val flags = adapter.nearbyFlags(configured) or LEGACY_BLE
        AndroidPeerSdk(NativeBridge.open((directory ?: defaultDirectory(context)).absolutePath, adapter, flags), adapter.handoffEnvironment(),
          context.applicationContext, flags and AndroidWifiRole.GROUP_CLIENT.capabilityFlag != 0)
      } catch (failure: Throwable) {
        adapter.close()
        throw failure
      }
    }
  }
}

internal const val DEFAULT_WRAPPING_KEY_ALIAS = "peer-v5-ed25519-wrapping-v1"

class AndroidPeerHost internal constructor(handle: Long) : AndroidHandle(handle) {
  val address: String get() = requireNotNull(NativeBridge.hostAddress(liveHandle(), false))
  val quicAddress: String? get() = NativeBridge.hostAddress(liveHandle(), true)
  suspend fun openInvitation(): String = io(NativeBridge::invite)
  suspend fun closeInvitation() = io(NativeBridge::closeInvitation)
  suspend fun enableDiscovery(address: InetSocketAddress): String =
    io { NativeBridge.enableDiscovery(it, address.numeric()) }
  suspend fun accept(timeoutMillis: Long = 1_000): AndroidPeer? =
    ownedOperationIo { owner, operation -> NativeBridge.acceptOperation(owner, timeoutMillis, operation).takeIf { handle -> handle != 0L }?.let(::AndroidPeer) }
}

/** Cancelling a request stops its local wait. Effects the remote peer already saw can persist. */
class AndroidPeer internal constructor(handle: Long) : AndroidHandle(handle) {
  suspend fun peerId(): ByteArray = io { NativeBridge.peerId(it, true) }

  /** The session's actual business link, including changes after recovery. */
  suspend fun currentLink(): AndroidLinkSelection = io { AndroidLinkSelection.decode(NativeBridge.peerLink(it)) }

  /** Candidates exchanged by the authenticated session. Collection does not start nearby discovery. */
  fun linkCandidates(): kotlinx.coroutines.flow.Flow<List<AndroidLinkSelection>> = kotlinx.coroutines.flow.flow {
    var previous: IntArray? = null
    while (true) {
      val next = operationIo { peer, operation -> NativeBridge.peerCandidates(peer, previous, 1_000, operation) }
      if (next != null) {
        previous = next
        emit(next.map(AndroidLinkSelection::decode))
      }
    }
  }

  /** Checks whether both peers negotiated a switchable session. */
  suspend fun supportsLinkChanges(): Boolean = io { NativeBridge.supportsLinkChanges(it) }

  /** Requests a switch to the selected link, keeping the session and its open pipes. */
  suspend fun upgrade(link: AndroidLinkSelection) = operationIo { peer, operation ->
    NativeBridge.upgradePeer(peer, link.encode(), operation)
  }

  suspend fun call(data: ByteArray): ByteArray = callWithBudget(data, DEFAULT_BUSINESS_TIMEOUT)

  suspend fun call(data: ByteArray, timeoutMillis: Long): ByteArray =
    callWithBudget(data, explicitBusinessTimeout(timeoutMillis))

  private suspend fun callWithBudget(data: ByteArray, timeoutMillis: Long): ByteArray =
    operationIo { peer, operation -> NativeBridge.callOperation(peer, data, timeoutMillis, operation) }
  suspend fun notify(data: ByteArray) =
    operationIo { peer, operation -> NativeBridge.notifyOperation(peer, data, operation) }

  /** One consumer per peer. Close or consume incoming calls and pipe requests. */
  fun events(): kotlinx.coroutines.flow.Flow<AndroidPeerEvent> = kotlinx.coroutines.flow.flow {
    while (true) {
      val event = nextEvent() ?: continue
      emit(event)
      if (event == AndroidPeerEvent.Disconnected) break
    }
  }

  suspend fun nextEvent(timeoutMillis: Long = 1_000): AndroidPeerEvent? = ownedOperationIo { peer, operation ->
    val event = NativeBridge.pollOperation(peer, timeoutMillis, operation) ?: return@ownedOperationIo null
    when (event.kind) {
      0 -> AndroidPeerEvent.Notification(checkNotNull(event.payload))
      1 -> AndroidPeerEvent.Call(event.token, checkNotNull(event.payload))
      2 -> AndroidPeerEvent.PipeRequest(event.token, checkNotNull(event.name))
      3 -> AndroidPeerEvent.Disconnected
      else -> error("Unknown V5 peer event")
    }
  }

  suspend fun openPipe(name: String): AndroidPipe = openPipeWithBudget(name, DEFAULT_BUSINESS_TIMEOUT)

  suspend fun openPipe(name: String, timeoutMillis: Long): AndroidPipe =
    openPipeWithBudget(name, explicitBusinessTimeout(timeoutMillis))

  private suspend fun openPipeWithBudget(name: String, timeoutMillis: Long): AndroidPipe =
    ownedOperationIo { peer, operation -> AndroidPipe(NativeBridge.openPipeOperation(peer, name, timeoutMillis, operation)) }
}

class AndroidPipe internal constructor(handle: Long) : AndroidHandle(handle) {
  enum class Carrier { GATT, TCP, QUIC, RFCOMM }

  /** The current business carrier, including after the session switches links. */
  val carrier: Carrier get() = Carrier.entries[NativeBridge.pipeCarrier(liveHandle())]

  suspend fun read(): ByteArray? = readWithBudget(DEFAULT_BUSINESS_TIMEOUT)

  suspend fun read(timeoutMillis: Long): ByteArray? = readWithBudget(explicitBusinessTimeout(timeoutMillis))

  private suspend fun readWithBudget(timeoutMillis: Long): ByteArray? =
    operationIo { pipe, operation -> NativeBridge.readPipeOperation(pipe, timeoutMillis, operation) }
  /** Reads into the selected byte range, returning zero at EOF or for an empty range. */
  suspend fun readInto(
    data: ByteArray,
    offset: Int = 0,
    length: Int = data.size - offset,
  ): Int = readIntoWithBudget(data, offset, length, DEFAULT_BUSINESS_TIMEOUT)

  suspend fun readInto(
    data: ByteArray,
    offset: Int = 0,
    length: Int = data.size - offset,
    timeoutMillis: Long,
  ): Int = readIntoWithBudget(data, offset, length, explicitBusinessTimeout(timeoutMillis))

  private suspend fun readIntoWithBudget(
    data: ByteArray,
    offset: Int,
    length: Int,
    timeoutMillis: Long,
  ): Int = operationIo { pipe, operation ->
    NativeBridge.readPipeIntoOperation(pipe, data, offset, length, timeoutMillis, operation)
  }

  suspend fun write(data: ByteArray) = write(data, 0, data.size)

  suspend fun write(data: ByteArray, timeoutMillis: Long) =
    write(data, 0, data.size, timeoutMillis)

  suspend fun write(data: ByteArray, offset: Int, length: Int) =
    writeWithBudget(data, offset, length, DEFAULT_BUSINESS_TIMEOUT)

  /**
   * Writes the selected range in bounded batches. Keep the range stable until the call returns.
   * Set [timeoutMillis] between 0 and 120,000. The deadline covers waiting for the writer and
   * sending every batch. A timeout throws [SocketTimeoutException]. Both timeout and cancellation
   * close the pipe. The peer may already have received a prefix.
   */
  suspend fun write(data: ByteArray, offset: Int, length: Int, timeoutMillis: Long) =
    writeWithBudget(data, offset, length, explicitBusinessTimeout(timeoutMillis))

  private suspend fun writeWithBudget(data: ByteArray, offset: Int, length: Int, timeoutMillis: Long) =
    writeIo { NativeBridge.writePipe(it, data, offset, length, timeoutMillis) }

  suspend fun finish() = finishWithBudget(DEFAULT_BUSINESS_TIMEOUT)

  /**
   * Finishes the write half within [timeoutMillis] (0 to 120,000 ms).
   * A timeout throws [SocketTimeoutException]. Both timeout and cancellation close the pipe.
   */
  suspend fun finish(timeoutMillis: Long) = finishWithBudget(explicitBusinessTimeout(timeoutMillis))

  private suspend fun finishWithBudget(timeoutMillis: Long) = writeIo { NativeBridge.finishPipe(it, timeoutMillis) }

  private suspend fun writeIo(operation: (Long) -> Unit) {
    try {
      withContext(Dispatchers.IO) {
        val handle = liveHandle()
        // Run JNI inline so the caller cannot reuse its array while JNI is still copying it.
        // Parent cancellation can invoke close on another thread while this thread is in JNI.
        suspendCancellableCoroutine<Unit> { continuation ->
          continuation.invokeOnCancellation { close() }
          if (continuation.isActive) {
            try {
              operation(handle)
            } catch (failure: Throwable) {
              continuation.resumeWithException(failure)
              return@suspendCancellableCoroutine
            }
            continuation.resume(Unit)
          }
        }
      }
    } catch (failure: SocketTimeoutException) {
      close()
      throw failure
    } catch (failure: CancellationException) {
      close()
      throw failure
    }
  }
}

/** Owns a single native SDK resource. Close when the resource is no longer needed. */
abstract class AndroidHandle internal constructor(value: Long) : AutoCloseable {
  private val handle = AtomicLong(value.also { check(it != 0L) })

  protected fun liveHandle(): Long = handle.get().also { check(it != 0L) { "V5 resource is closed" } }

  protected suspend fun <T> io(operation: (Long) -> T): T =
    withContext(Dispatchers.IO) { operation(liveHandle()) }

  protected suspend fun <T : AutoCloseable?> ioOwned(operation: (Long) -> T): T =
    ownedIo { operation(liveHandle()) }

  protected suspend fun <T> operationIo(work: (Long, Long) -> T): T = withContext(Dispatchers.IO) {
    val owner = liveHandle()
    val request = NativeBridge.beginOperation(owner)
    try {
      suspendCancellableCoroutine { completion ->
        completion.invokeOnCancellation { NativeBridge.close(request) }
        if (completion.isActive) completion.resumeWith(runCatching { work(owner, request) })
      }
    } finally {
      NativeBridge.close(request)
    }
  }

  protected suspend fun <T : AutoCloseable?> ownedOperationIo(work: (Long, Long) -> T): T {
    var result: T? = null
    return try {
      operationIo { owner, request -> work(owner, request).also { result = it } }
    } catch (failure: Throwable) {
      result?.close()
      throw failure
    }
  }

  protected suspend fun <T> consume(operation: (Long) -> T): T =
    withContext(Dispatchers.IO) { consumeNow(operation) }

  protected fun <T> consumeNow(operation: (Long) -> T): T {
    val id = handle.getAndSet(0)
    check(id != 0L) { "V5 resource is closed" }
    try { return operation(id) } finally { NativeBridge.close(id) }
  }

  protected fun consumeIfOpen(operation: (Long) -> Unit) {
    val id = handle.getAndSet(0)
    if (id != 0L) {
      try { operation(id) } finally { NativeBridge.close(id) }
    }
  }

  final override fun close() {
    val id = handle.getAndSet(0)
    if (id != 0L) NativeBridge.close(id)
  }
}

private fun InetSocketAddress.numeric(): String {
  val address = requireNotNull(address) { "Resolve the endpoint before opening a V5 connection" }
  val ip = requireNotNull(address.hostAddress).substringBefore('%')
  return if (address is Inet6Address) {
    val scope = address.scopeId.takeIf { it != 0 }?.let { "%$it" }.orEmpty()
    "[$ip$scope]:$port"
  } else "$ip:$port"
}

internal suspend fun <T : AutoCloseable?> ownedIo(operation: () -> T): T {
  var result: T? = null
  return try {
    withContext(Dispatchers.IO) { operation().also { result = it } }
  } catch (failure: Throwable) {
    result?.close()
    throw failure
  }
}
