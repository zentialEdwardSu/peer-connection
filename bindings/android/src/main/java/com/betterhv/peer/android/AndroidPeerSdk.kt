package com.betterhv.peer.android

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.File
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
  }
}

/** Carrier requirements for a pinned V5 connection. */
enum class AndroidTransportPolicy(internal val nativeValue: Int) {
  AUTO(0),
  TCP_ONLY(1),
  QUIC_ONLY(2),
}

/** Application-facing V5 runtime with Android-owned platform adapters. */
class AndroidPeerSdk private constructor(handle: Long, private val handoff: AndroidHandoffEnvironment? = null) : AndroidHandle(handle) {
  suspend fun peerId(): ByteArray = io { NativeBridge.peerId(it, false) }

  suspend fun pairedPeers(): List<AndroidPairedPeer> = io { NativeBridge.pairedPeers(it).asList() }

  suspend fun startDiscovery(network: AndroidHandoffNetwork, pair: Boolean = true, resume: Boolean = true): AndroidDiscoverySession =
    ioOwned { AndroidDiscoverySession(NativeBridge.startDiscovery(it, network == AndroidHandoffNetwork.P2P, pair, resume), network) }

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
    ioOwned { AndroidPeer(NativeBridge.pair(it, endpoint.numeric(), code)) }

  /** Opens a V5 session with the pinned peer, preferring QUIC where available. */
  suspend fun connect(
    endpoint: InetSocketAddress,
    peerId: ByteArray,
    policy: AndroidTransportPolicy = AndroidTransportPolicy.AUTO,
  ): AndroidPeer =
    ioOwned { AndroidPeer(NativeBridge.connect(it, endpoint.numeric(), peerId, policy.nativeValue)) }

  /** Opens the explicitly requested carrier. */
  suspend fun connect(endpoint: InetSocketAddress, peerId: ByteArray, quic: Boolean): AndroidPeer =
    connect(endpoint, peerId, if (quic) AndroidTransportPolicy.QUIC_ONLY else AndroidTransportPolicy.TCP_ONLY)

  /** Returns unverified LAN announcements for callers to select and authenticate. */
  suspend fun discover(target: InetSocketAddress, timeoutMillis: Long = 1_000): List<String> =
    io { NativeBridge.discover(it, target.numeric(), timeoutMillis).asList() }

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
  ): AndroidPeerSdk = suspendCancellableCoroutine { continuation ->
    val owner = liveHandle()
    val id = wirelessRequestIds.incrementAndGet()
    val generation = NativeBridge.schedulePreparation(owner, id, timeoutMillis)
    continuation.invokeOnCancellation { NativeBridge.cancelPreparation(owner, id, generation) }
    val network = ssid?.copyOf()
    val password = passphrase?.copyOf()
    CoroutineScope(Dispatchers.IO).launch {
      try {
        val scope = AndroidPeerSdk(NativeBridge.prepare(owner, id, generation, role.ordinal, remote?.address, network, password))
        continuation.resume(scope) { scope.close() }
      } catch (failure: Exception) {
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

    /** Opens the app's one runtime with confirmed BLE stop and supervised Wi-Fi Direct enabled. */
    suspend fun openForHandoff(
      context: Context,
      directory: File = File(context.noBackupFilesDir, "peer-demo-v1"),
      wrappingKeyAlias: String = DEFAULT_WRAPPING_KEY_ALIAS,
      verifiedWifiRoles: Set<AndroidWifiRole> = emptySet(),
      goNetworkNameLabel: String? = null,
      consent: suspend (WirelessApproval) -> Boolean = { false },
    ): AndroidPeerSdk = ownedIo {
      require(wrappingKeyAlias.isNotBlank())
      val routes = AndroidHandoffRoutes(context.applicationContext)
      val adapter = AndroidPlatform(context, consent, AndroidIdentityProtection(wrappingKeyAlias),
        preserveUplink = true, awaitRadioStop = true, unsubscribeOnDisconnect = true,
        uplinkPreserved = routes::preserved, goNetworkNameLabel = goNetworkNameLabel?.let(::GoNetworkNameLabel),
        handoffRoutes = routes)
      try {
        val configured = verifiedWifiRoles.fold(0) { mask, role -> mask or role.capabilityFlag }
        val flags = (configured and (AndroidWifiRole.GROUP_OWNER.capabilityFlag or adapter.handoffClientFlags())) or 4 or 16
        AndroidPeerSdk(NativeBridge.open(directory.absolutePath, adapter, flags), AndroidHandoffEnvironment(adapter, routes))
      } catch (failure: Throwable) {
        adapter.close()
        throw failure
      }
    }

    /**
     * Opens one SDK in app-private storage. The consent handler runs on the main thread,
     * receives the exact request ID and generation, and can await Android permission UI.
     * Only supply roles verified on the intended hardware.
     */
    suspend fun open(
      context: Context,
      directory: File = File(context.noBackupFilesDir, "peer-v5"),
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
      directory: File = File(context.noBackupFilesDir, "peer-v5"),
      wrappingKeyAlias: String = DEFAULT_WRAPPING_KEY_ALIAS,
      verifiedWifiRoles: Set<AndroidWifiRole> = emptySet(),
      goNetworkNameLabel: String?,
      consent: suspend (WirelessApproval) -> Boolean = { false },
    ): AndroidPeerSdk = ownedIo {
      require(wrappingKeyAlias.isNotBlank())
      val label = goNetworkNameLabel?.let(::GoNetworkNameLabel)
      val adapter = AndroidPlatform(context, consent, AndroidIdentityProtection(wrappingKeyAlias),
        goNetworkNameLabel = label)
      try {
        val flags = verifiedWifiRoles.fold(0) { mask, role -> mask or role.capabilityFlag }
        AndroidPeerSdk(NativeBridge.open(directory.absolutePath, adapter, flags))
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
    ioOwned { NativeBridge.accept(it, timeoutMillis).takeIf { handle -> handle != 0L }?.let(::AndroidPeer) }
}

class AndroidPeer internal constructor(handle: Long) : AndroidHandle(handle) {
  suspend fun peerId(): ByteArray = io { NativeBridge.peerId(it, true) }
  suspend fun call(data: ByteArray, timeoutMillis: Long = 30_000): ByteArray =
    io { NativeBridge.call(it, data, timeoutMillis) }
  suspend fun notify(data: ByteArray) = io { NativeBridge.notify(it, data) }

  suspend fun nextEvent(timeoutMillis: Long = 1_000): AndroidPeerEvent? = ioOwned {
    val event = NativeBridge.poll(it, timeoutMillis) ?: return@ioOwned null
    when (event.kind) {
      0 -> AndroidPeerEvent.Notification(checkNotNull(event.payload))
      1 -> AndroidPeerEvent.Call(event.token, checkNotNull(event.payload))
      2 -> AndroidPeerEvent.PipeRequest(event.token, checkNotNull(event.name))
      3 -> AndroidPeerEvent.Disconnected
      else -> error("Unknown V5 peer event")
    }
  }

  suspend fun openPipe(name: String, timeoutMillis: Long = 30_000): AndroidPipe =
    ioOwned { AndroidPipe(NativeBridge.openPipe(it, name, timeoutMillis)) }
}

class AndroidPipe internal constructor(handle: Long) : AndroidHandle(handle) {
  enum class Carrier { GATT, TCP, QUIC }

  /** The actual carrier selected when this pipe opened. */
  val carrier: Carrier get() = Carrier.entries[NativeBridge.pipeCarrier(liveHandle())]

  suspend fun read(timeoutMillis: Long = 30_000): ByteArray? = io { NativeBridge.readPipe(it, timeoutMillis) }
  /** Reads into the selected byte range, returning zero at EOF or for an empty range. */
  suspend fun readInto(
    data: ByteArray,
    offset: Int = 0,
    length: Int = data.size - offset,
    timeoutMillis: Long = 30_000,
  ): Int = io { NativeBridge.readPipeInto(it, data, offset, length, timeoutMillis) }

  suspend fun write(data: ByteArray) = write(data, 0, data.size)

  suspend fun write(data: ByteArray, timeoutMillis: Long) =
    write(data, 0, data.size, timeoutMillis)

  suspend fun write(data: ByteArray, offset: Int, length: Int) =
    write(data, offset, length, 30_000)

  /**
   * Writes the selected range in bounded batches. Keep the range stable until the call returns.
   * Set [timeoutMillis] between 0 and 120,000. The deadline covers waiting for the writer and
   * sending every batch. A timeout throws [SocketTimeoutException]. Both timeout and cancellation
   * close the pipe. The peer may already have received a prefix.
   */
  suspend fun write(data: ByteArray, offset: Int, length: Int, timeoutMillis: Long) =
    writeIo { NativeBridge.writePipe(it, data, offset, length, timeoutMillis) }

  suspend fun finish() = finish(30_000)

  /**
   * Finishes the write half within [timeoutMillis] (0 to 120,000 ms).
   * A timeout throws [SocketTimeoutException]. Both timeout and cancellation close the pipe.
   */
  suspend fun finish(timeoutMillis: Long) = writeIo { NativeBridge.finishPipe(it, timeoutMillis) }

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

  protected suspend fun <T> consume(operation: (Long) -> T): T =
    withContext(Dispatchers.IO) { consumeNow(operation) }

  protected fun <T> consumeNow(operation: (Long) -> T): T {
    val id = handle.getAndSet(0)
    check(id != 0L) { "V5 resource is closed" }
    try { return operation(id) } finally { NativeBridge.close(id) }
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
