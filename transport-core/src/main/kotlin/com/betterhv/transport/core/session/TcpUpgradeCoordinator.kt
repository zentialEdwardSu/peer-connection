package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.lan.TcpUpgradeEndpoint
import com.betterhv.transport.core.lan.UpgradeTcpListener
import com.betterhv.transport.core.lan.UpgradeTcpSocket
import com.betterhv.transport.core.spi.WirelessAttempt
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.security.MessageDigest
import java.util.UUID

private val TCP_BINDING_DOMAIN = "peer-transport/upgrade/tcp/1".encodeToByteArray()

/** Each attempt owns one control route and one candidate. State transitions use the connection monitor. */
internal class TcpUpgradeCoordinator<F : Any>(
  private val connection: PeerConnection<F>,
  private val control: UpgradeControl,
  private val endpoint: TcpUpgradeEndpoint,
) {
  private enum class Stage { AwaitAccept, Preparing, AwaitReady, AwaitReadyAck, AwaitArm, Candidate }

  private inner class Attempt(
    val id: ByteArray,
    val localProposal: Boolean,
    val plan: TcpUpgradePlan,
    val old: PeerConnection<F>.AttachedLink,
    val generation: Long,
    val caps: Pair<ByteArray, ByteArray>,
    val grace: Int,
    val proposal: ByteArray,
  ) {
    val key = idKey(id)
    val listenerLocal = plan.listener.matches(connection.session)
    val result = CompletableDeferred<LinkRoute>()
    var stage = if (localProposal) Stage.AwaitAccept else Stage.Preparing
    var started = endpoint.clock()
    var duration = PREPARATION_MILLIS
    var armed = false
    var approved: ByteArray? = null
    var ready: ByteArray? = null
    var ack0: ByteArray? = null
    var nonce: ByteArray? = null
    var claimed = false
    var listener: UpgradeTcpListener? = null
    var lease: AutoCloseable? = null
    var leaseLost = false
    val hasLostLease get() = leaseLost || (lease as? PlatformUpgradeLease)?.isLost == true
    var worker: Job? = null
    var timer: Job? = null
    var retry: Job? = null
    var candidate: PeerConnection<F>.AttachedLink? = null
    val received = mutableMapOf<Int, ByteArray>()
    val answers = mutableMapOf<Int, ByteArray>()
  }

  private class Ended(val digest: ByteArray, val answer: ByteArray?, val controlInstance: Long)
  private class Committed(val id: ByteArray, val request: ByteArray, val ack: ByteArray)
  private val history = mutableMapOf<UUID, Ended>()
  private val committed = mutableMapOf<Long, Committed>()
  private var active: Attempt? = null
  private val session get() = connection.session
  private val platform get() = endpoint.driver as? PlatformTcpDriver
  val capabilities: Int get() = if (platform?.revoked?.value == true) 0 else endpoint.driver.modes

  fun usesDriver(driver: TcpUpgradeDriver): Boolean = endpoint.driver === driver

  fun watchProvider() {
    val provider = platform ?: return
    connection.scope.launch {
      provider.revoked.first { it }
      val attempt = synchronized(connection) { active }
      attempt?.let { terminate(it, TransportErrorCode.ERROR_CANCELLED, notify = true) }
      connection.dropPlatformRoutes()
    }
  }

  suspend fun request(plan: TcpUpgradePlan, route: LinkRoute? = null): LinkRoute {
    withTimeoutOrNull(TransportClient.CONTROL_TIMEOUT_MILLIS) { control.capsReceived.await() }
      ?: failUpgrade(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, "Missing CAPS")
    checkDeadline()
    val attempt = synchronized(connection) {
      checkPairing()
      if (active != null) failUpgrade(TransportErrorCode.ERROR_BUSY, "Upgrade already in progress")
      if (history.size >= MAX_HISTORY) failUpgrade(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "Upgrade history full")
      val caps = negotiatedCaps()
      val grace = negotiate(plan, caps)
      val old = chooseControlRoute(plan, route)
      val id = generateSequence { TransportCrypto.randomBytes(ID_BYTES) }.first {
        it.any { value -> value != 0.toByte() } && idKey(it) !in history
      }
      val proposal = encode(
        old, caps, upgradeMessage(
          UpgradeOpcode.PROPOSE, id, UpgradeTag.GRACE to upgradeShort(grace),
          UpgradeTag.MODE to byteArrayOf(plan.mode.wire.toByte()), UpgradeTag.CARRIER to byteArrayOf(1),
          UpgradeTag.LISTENER to byteArrayOf(plan.listener.wire.toByte()),
        ),
      )
      Attempt(id, true, plan, old, connection.nextUpgradeGeneration(), caps, grace, proposal).also {
        connection.queueUpgrade(old, proposal)
        active = it
        scheduleDeadline(it)
        repeatFlight(it, Stage.AwaitAccept, proposal)
      }
    }
    return try {
      attempt.result.await()
    } catch (cancelled: CancellationException) {
      terminate(attempt, TransportErrorCode.ERROR_CANCELLED, notify = true)
      throw cancelled
    }
  }

  suspend fun receive(link: PeerConnection<F>.AttachedLink, bytes: ByteArray) {
    checkDeadline()
    val limit = control.sharedLimit(link.cipher)
    val message = try {
      UpgradeCodecV1.readEnvelope(bytes, limit)
    } catch (error: UnrecognizedUpgradeOpcode) {
      failCorrelated(link, error.upgradeId, error.code)
      return
    }
    try {
      UpgradeCodecV1.validate(message)
    } catch (error: TransportException) {
      if (isTerminal(message.opcode)) {
        runCatching { control.log("Invalid upgrade ${message.opcode.name} (code ${error.code.wireCode})") }
      } else {
        failCorrelated(link, message.upgradeId, error.code, message.opcode == UpgradeOpcode.PROPOSE, bytes)
      }
      return
    }
    if (message.opcode == UpgradeOpcode.PROPOSE) {
      receiveProposal(link, message, bytes)
      return
    }
    var failed: Attempt? = null
    try {
      synchronized(connection) {
        val committedFlight = committed[link.route.instanceId]
        if (committedFlight != null && message.opcode == UpgradeOpcode.COMMIT &&
          message.upgradeId.contentEquals(committedFlight.id)
        ) {
          if (!bytes.contentEquals(committedFlight.request)) mismatch("Committed flight changed")
          connection.queueUpgrade(link, committedFlight.ack)
          return
        }
        val current = active?.takeIf { it.id.contentEquals(message.upgradeId) }
        if (current == null) {
          if (!isTerminal(message.opcode)) {
            failCorrelated(link, message.upgradeId, TransportErrorCode.ERROR_PROTOCOL_MISMATCH, bytes = bytes)
          }
          return
        }
        if (link !== current.old) mismatch("Upgrade flight on another link")
        failed = current
        ensureCurrent(current)
        if (isTerminal(message.opcode)) {
          if (!terminalAllowed(current, message.opcode)) {
            throw RemoteUpgradeEnded(TransportErrorCode.ERROR_PROTOCOL_MISMATCH)
          }
          throw RemoteUpgradeEnded(message.reason())
        }
        val key = flightKey(message)
        current.received[key]?.let { previous ->
          if (!previous.contentEquals(bytes)) mismatch("Upgrade flight changed")
          current.answers[key]?.let { connection.queueUpgrade(link, it) }
          return
        }
        current.received[key] = bytes
        when (message.opcode) {
          UpgradeOpcode.ACCEPT -> accepted(current, message, bytes)
          UpgradeOpcode.READY -> ready(current, message, bytes)
          UpgradeOpcode.READY_ACK -> readyAck(current, message, bytes)
          else -> mismatch("Candidate control on the old route")
        }
      }
    } catch (error: RemoteUpgradeEnded) {
      failed?.let { terminate(it, error.code, notify = false) }
    } catch (error: TransportException) {
      val attempt = failed
      if (attempt != null) terminate(attempt, error.code, notify = true)
      else throw error
    } catch (error: ExchangeException) {
      failed?.let { terminate(it, error.code, notify = false) }
    }
  }

  private fun receiveProposal(link: PeerConnection<F>.AttachedLink, message: UpgradeMessage, bytes: ByteArray) {
    var displaced: Attempt? = null
    var created: Attempt? = null
    try {
      synchronized(connection) {
        checkPairing()
        val key = idKey(message.upgradeId)
        history[key]?.let { previous ->
          if (link.route.instanceId == previous.controlInstance) {
            if (!previous.digest.contentEquals(hash(bytes))) mismatch("Upgrade proposal changed")
            previous.answer?.let { connection.queueUpgrade(link, it) }
          }
          return
        }
        val pending = active
        if (pending != null) {
          if (pending.id.contentEquals(message.upgradeId) && pending.old !== link) {
            mismatch("Proposal on another link")
          }
          if (pending.old === link && pending.id.contentEquals(message.upgradeId) && !pending.localProposal) {
            if (!pending.proposal.contentEquals(bytes)) mismatch("Upgrade proposal changed")
            pending.approved?.let { connection.queueUpgrade(link, it) }
            return
          }
          if (!pending.localProposal || pending.stage != Stage.AwaitAccept) {
            failUpgrade(TransportErrorCode.ERROR_BUSY, "Upgrade already accepted")
          }
          if (pending.id.contentEquals(message.upgradeId)) {
            displaced = pending
            active = null
            failUpgrade(TransportErrorCode.ERROR_BUSY, "Simultaneous identical upgrade IDs")
          }
          if (session.initiator) failUpgrade(TransportErrorCode.ERROR_BUSY, "Original initiator wins")
        }
        if (history.size + (if (pending == null) 0 else 1) >= MAX_HISTORY) {
          failUpgrade(TransportErrorCode.ERROR_RESOURCE_EXHAUSTED, "Upgrade history full")
        }
        val caps = negotiatedCaps()
        val plan = proposalPlan(message)
        val grace = negotiate(plan, caps)
        if (grace != message.number(UpgradeTag.GRACE)) mismatch("Unexpected grace interval")
        chooseControlRoute(plan, link.route)
        if (pending != null) {
          displaced = pending
          remember(pending)
        }
        val attempt = Attempt(
          message.upgradeId, false, plan, link, connection.nextUpgradeGeneration(), caps, grace, bytes,
        )
        active = attempt
        created = attempt
        val acceptance = upgradeMessage(UpgradeOpcode.ACCEPT, attempt.id, UpgradeTag.DIGEST to hash(bytes))
        attempt.approved = emit(attempt, acceptance)
        scheduleDeadline(attempt)
        prepareAfterAccept(attempt)
      }
    } catch (error: TransportException) {
      failCorrelated(link, message.upgradeId, error.code, proposal = true, bytes = bytes)
    } catch (error: ExchangeException) {
      created?.let { terminate(it, error.code, notify = false) }
    } finally {
      displaced?.let { cleanup(it, TransportErrorCode.ERROR_BUSY) }
    }
  }

  private fun accepted(attempt: Attempt, message: UpgradeMessage, bytes: ByteArray) {
    if (!attempt.localProposal || attempt.stage != Stage.AwaitAccept) mismatch("Unexpected ACCEPT")
    if (!checkNotNull(message[UpgradeTag.DIGEST]).contentEquals(hash(attempt.proposal))) mismatch("ACCEPT digest")
    attempt.approved = bytes
    prepareAfterAccept(attempt)
  }

  private fun prepareAfterAccept(attempt: Attempt) {
    attempt.retry?.cancel()
    attempt.stage = Stage.AwaitReady
    if (!attempt.listenerLocal) return
    attempt.stage = Stage.Preparing
    launch(attempt) {
      synchronized(connection) {
        ensureCurrent(attempt)
        chooseControlRoute(attempt.plan, attempt.old.route)
      }
      val provider = platform
      val binding = if (provider == null) endpoint.driver.prepareListener(attempt.plan) else {
        provider.listen(permitted(attempt, provider, afterArming = false))
      }
      ownLease(attempt, binding.lease)
      val listener = endpoint.resolver.listener(connection, endpoint.pairing, binding) {
        synchronized(connection) { ensureCurrent(attempt) }
      }
      try {
        synchronized(connection) {
          ensureCurrent(attempt)
          attempt.listener = listener
          val fields = arrayListOf(
            UpgradeTag.ADDR to binding.address.address,
            UpgradeTag.PORT to upgradeShort(listener.port),
            UpgradeTag.NONCE to TransportCrypto.randomBytes(ID_BYTES),
          )
          val credentials = binding.credentials
          if ((credentials != null) != (attempt.plan.mode != TcpUpgradeMode.LAN)) {
            failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Required group credentials unavailable")
          }
          credentials?.let {
            fields += UpgradeTag.SSID to it.ssid
            fields += UpgradeTag.PASS to it.passphrase
          }
          attempt.stage = Stage.AwaitReadyAck
          val ready = emit(attempt, upgradeMessage(UpgradeOpcode.READY, attempt.id, *fields.toTypedArray()))
          attempt.ready = ready
          repeatFlight(attempt, Stage.AwaitReadyAck, ready)
        }
        val socket = listener.accept { ticket ->
          synchronized(connection) {
            if (active !== attempt || expired(attempt) || !attempt.armed || attempt.claimed || attempt.hasLostLease ||
              !endpoint.resolver.isCurrent(connection, endpoint.pairing) || platform?.revoked?.value == true ||
              !ticket.connectionNonce.contentEquals(attempt.nonce)
            ) false else {
              attempt.claimed = true
              true
            }
          }
        }
        runCandidate(attempt, socket)
      } finally {
        runCatching { listener.close() }
      }
    }
  }

  private fun ready(attempt: Attempt, message: UpgradeMessage, bytes: ByteArray) {
    if (attempt.listenerLocal || attempt.stage != Stage.AwaitReady) mismatch("Unexpected READY")
    val ssid = message[UpgradeTag.SSID]
    if ((ssid != null) != (attempt.plan.mode != TcpUpgradeMode.LAN) || message[UpgradeTag.CA] != null) {
      failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "READY does not match the selected mode or carrier")
    }
    val provider = platform
    if (provider != null) {
      launch(attempt) {
        permitted(attempt, provider, afterArming = false)
        synchronized(connection) {
          ensureCurrent(attempt)
          acknowledgeReady(attempt, message, bytes)
        }
      }
    } else acknowledgeReady(attempt, message, bytes)
  }

  private fun acknowledgeReady(attempt: Attempt, message: UpgradeMessage, bytes: ByteArray) {
    val nonce = TransportCrypto.randomBytes(ID_BYTES)
    attempt.nonce = nonce
    attempt.ready = bytes
    attempt.stage = Stage.AwaitArm
    val ack = emit(
      attempt, upgradeMessage(
        UpgradeOpcode.READY_ACK, attempt.id, UpgradeTag.NONCE to nonce, UpgradeTag.DIGEST to hash(bytes),
        UpgradeTag.PHASE to byteArrayOf(0),
      ),
    )
    attempt.ack0 = ack
    attempt.answers[flightKey(message)] = ack
    repeatFlight(attempt, Stage.AwaitArm, ack)
  }

  private fun readyAck(attempt: Attempt, message: UpgradeMessage, bytes: ByteArray) {
    val phase = message.number(UpgradeTag.PHASE)
    val listener = attempt.listenerLocal
    val expectedStage = if (listener) Stage.AwaitReadyAck else Stage.AwaitArm
    if (attempt.stage != expectedStage || phase != if (listener) 0 else 1) mismatch("Unexpected READY_ACK")
    if (message[UpgradeTag.CA] != null) failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "QUIC is unavailable")
    val previous = if (listener) attempt.ready else attempt.ack0
    if (!checkNotNull(message[UpgradeTag.DIGEST]).contentEquals(hash(checkNotNull(previous)))) {
      mismatch("READY_ACK digest")
    }
    attempt.retry?.cancel()
    if (listener) {
      val nonce = checkNotNull(message[UpgradeTag.NONCE])
      if (connection.isUpgradeNonce(nonce)) mismatch("Upgrade nonce already reserved")
      connection.reserveUpgradeNonce(nonce)
      attempt.nonce = nonce
      attempt.ack0 = bytes
    }
    arm(attempt)
    if (listener) {
      val confirmation = emit(attempt, proof(UpgradeOpcode.READY_ACK, attempt.id, 1, hash(bytes)))
      attempt.answers[flightKey(message)] = confirmation
    } else {
      val ready = UpgradeCodecV1.decode(checkNotNull(attempt.ready))
      launch(attempt) {
        synchronized(connection) {
          ensureCurrent(attempt)
          checkImpact(attempt.plan, false, attempt.old, afterArming = true)
        }
        val credentials = ready[UpgradeTag.SSID]?.let { UpgradeCredentials(it, checkNotNull(ready[UpgradeTag.PASS])) }
        val address = checkNotNull(ready[UpgradeTag.ADDR])
        val provider = platform
        val binding = if (provider == null) endpoint.driver.dialBinding(attempt.plan, address, credentials) else {
          provider.dial(permitted(attempt, provider, afterArming = true), address, credentials)
        }
        ownLease(attempt, binding.lease)
        if (!binding.remoteAddress.address.contentEquals(ready[UpgradeTag.ADDR])) {
          failUpgrade(TransportErrorCode.ERROR_INVALID_ENDPOINT, "Driver changed the advertised endpoint")
        }
        val socket = endpoint.resolver.dial(
          connection, endpoint.pairing, binding, ready.number(UpgradeTag.PORT), checkNotNull(attempt.nonce),
        ) {
          synchronized(connection) { ensureCurrent(attempt) }
        }
        runCandidate(attempt, socket)
      }
    }
  }

  private fun arm(attempt: Attempt) {
    if (!connection.supportsUpgradeControl(attempt.old) || !connection.armUpgrade()) {
      failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Control route closed")
    }
    attempt.armed = true
    attempt.stage = Stage.Candidate
    attempt.started = endpoint.clock()
    attempt.duration = attempt.grace.toLong()
    scheduleDeadline(attempt)
  }

  private suspend fun runCandidate(attempt: Attempt, socket: UpgradeTcpSocket) {
    var promoted = false
    try {
      val nonce = checkNotNull(attempt.nonce)
      val carrier = endpoint.driver.candidateCarrier(socket.link, nonce.copyOf(), socket.salt.copyOf())
      val link = if (attempt.plan.mode == TcpUpgradeMode.LAN) carrier else object : RecordLink by carrier {
        override val label = PeerConnection.LABEL_P2P
      }
      val cipher = session.linkCipher(PeerConnection.LABEL_TCP, nonce + socket.salt, link.maxRecordBytes)
      val entry = synchronized(connection) {
        ensureCurrent(attempt)
        check(attempt.armed && attempt.candidate == null)
        connection.registerCandidate(link, cipher, attempt.generation, attempt.plan.mode.medium, attempt.lease)
          ?.also { attempt.candidate = it }
          ?: failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Candidate no longer authorized")
      }
      val binding = bindingDigest(attempt, nonce, socket.salt)
      val exchange = CandidateExchange(link, cipher, attempt.id, controlLimit(entry, attempt.caps)) {
        synchronized(connection) {
          ensureCurrent(attempt)
          if (attempt.candidate !== entry || !connection.isAttached(entry)) mismatch("Stale candidate")
        }
      }
      val commit = exchange.commit(binding, attempt.listenerLocal, attempt.localProposal)
      synchronized(connection) {
        ensureCurrent(attempt)
        promoted = connection.promoteCandidate(entry, attempt.old, attempt.generation)
        if (!promoted) failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Candidate closed before commit")
        if (commit != null) committed[entry.route.instanceId] = Committed(attempt.id, commit.first, commit.second)
        active = null
        remember(attempt)
      }
      connection.activatePromotedLink(entry, attempt.old)
      cleanup(attempt, null)
      attempt.result.complete(entry.route)
    } finally {
      if (!promoted) socket.link.close()
    }
  }

  private fun bindingDigest(attempt: Attempt, nonce: ByteArray, salt: ByteArray): ByteArray {
    val (ours, theirs) = attempt.caps
    val (client, server) = if (session.initiator) ours to theirs else theirs to ours
    val digest = MessageDigest.getInstance("SHA-256")
    listOf(
      TCP_BINDING_DOMAIN, SessionKeys.sessionIdBytes(session.sessionId), client, server, attempt.proposal,
      checkNotNull(attempt.approved), checkNotNull(attempt.ready), checkNotNull(attempt.ack0), nonce, salt,
    ).forEach(digest::update)
    return digest.digest()
  }

  private fun ownLease(attempt: Attempt, lease: AutoCloseable?) {
    connection.retainUpgradeLease(lease)
    try {
      synchronized(connection) {
        ensureCurrent(attempt)
        attempt.lease = lease
      }
    } catch (error: Throwable) {
      connection.releaseLease(lease)
      throw error
    }
    if (lease is PlatformUpgradeLease) watchLease(attempt, lease)
  }

  private fun watchLease(attempt: Attempt, lease: PlatformUpgradeLease) {
    val watcher = connection.scope.launch(start = CoroutineStart.UNDISPATCHED) {
      lease.lost.first()
      val lost = synchronized(connection) {
        if (lease.isClosed) false else {
          attempt.leaseLost = true
          true
        }
      }
      if (lost) {
        terminate(attempt, TransportErrorCode.ERROR_CONNECTION_REFUSED, notify = true)
        attempt.candidate?.let(connection::abandonCandidate)
      }
    }
    lease.trackWatcher(watcher)
  }

  private fun launch(attempt: Attempt, block: suspend () -> Unit) {
    attempt.worker = connection.scope.launch {
      try {
        block()
      } catch (ended: RemoteUpgradeEnded) {
        terminate(attempt, ended.code, notify = false)
      } catch (cancelled: CancellationException) {
        throw cancelled
      } catch (error: Exception) {
        val reason = (error as? TransportException)?.code ?: (error as? ExchangeException)?.code
          ?: (error as? RecordCodec.RecordException)?.code ?: TransportErrorCode.ERROR_CONNECTION_REFUSED
        terminate(attempt, reason, notify = true)
      }
    }
  }

  private fun repeatFlight(attempt: Attempt, phase: Stage, bytes: ByteArray) {
    attempt.retry?.cancel()
    attempt.retry = connection.scope.launch {
      delay(RETRY_MILLIS)
      checkDeadline()
      synchronized(connection) {
        if (active === attempt && attempt.stage == phase && connection.isAttached(attempt.old)) {
          runCatching { connection.queueUpgrade(attempt.old, bytes) }
        }
      }
    }
  }

  private fun scheduleDeadline(attempt: Attempt) {
    attempt.timer?.cancel()
    attempt.timer = connection.scope.launch {
      val started = attempt.started
      val duration = attempt.duration
      while (isActive) {
        val remaining = duration - (endpoint.clock() - started)
        if (remaining <= 0) {
          checkDeadline(attempt)
          break
        }
        delay(remaining)
      }
    }
  }

  fun checkDeadline() = checkDeadline(null)

  private fun checkDeadline(expected: Attempt?) {
    val ended = synchronized(connection) {
      active?.takeIf { (expected == null || expected === it) && expired(it) }
    }
    ended?.let { terminate(it, TransportErrorCode.ERROR_CONNECTION_TIMEOUT, notify = true, onlyExpired = true) }
  }

  private fun expired(attempt: Attempt): Boolean = endpoint.clock() - attempt.started >= attempt.duration

  private fun ensureCurrent(attempt: Attempt) {
    if (active !== attempt || !connection.isLive()) {
      failUpgrade(TransportErrorCode.ERROR_CANCELLED, "Upgrade no longer active")
    }
    checkPairing()
    if (expired(attempt)) failUpgrade(TransportErrorCode.ERROR_CONNECTION_TIMEOUT, "Upgrade deadline")
    if (attempt.hasLostLease) failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Wireless lease lost")
  }

  private fun checkPairing() {
    platform?.checkRegistered()
    if (!endpoint.resolver.isCurrent(connection, endpoint.pairing)) {
      failUpgrade(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Pairing revoked")
    }
  }

  fun linkLost(link: PeerConnection<F>.AttachedLink) {
    checkDeadline()
    val ended = synchronized(connection) {
      committed.remove(link.route.instanceId)
      active?.takeIf { it.candidate === link || it.old === link && !it.armed }
    }
    ended?.let { terminate(it, TransportErrorCode.ERROR_CONNECTION_REFUSED, notify = false) }
  }

  fun explicitClose(label: String) {
    checkDeadline()
    val ended = synchronized(connection) {
      val ready = connection.upgradeRoutes()
      active?.takeIf {
        it.old.link.label == label || it.candidate?.link?.label == label ||
          ready.isNotEmpty() && ready.all { route -> route.link.label == label }
      }
    }
    ended?.let { terminate(it, TransportErrorCode.ERROR_CANCELLED, notify = true) }
  }

  fun closed() {
    endpoint.resolver.remove(connection)
    val ended = synchronized(connection) {
      committed.clear()
      active.also { active = null }
    }
    ended?.let { cleanup(it, TransportErrorCode.ERROR_CANCELLED) }
  }

  private fun terminate(
    attempt: Attempt,
    reason: TransportErrorCode,
    notify: Boolean,
    onlyExpired: Boolean = false,
  ) {
    val closeSession = synchronized(connection) {
      if (active !== attempt || onlyExpired && !expired(attempt)) return
      val close = connection.disarmUpgrade(attempt.generation)
      active = null
      val opcode = when {
        reason == TransportErrorCode.ERROR_CONNECTION_TIMEOUT -> UpgradeOpcode.TIMEOUT
        attempt.approved == null && !attempt.localProposal -> UpgradeOpcode.REJECT
        attempt.approved == null -> null
        else -> UpgradeOpcode.ABORT
      }
      val answer = if (notify && opcode != null && connection.isAttached(attempt.old)) runCatching {
        emit(attempt, terminal(opcode, attempt.id, reason))
      }.getOrNull() else null
      remember(attempt, answer)
      close
    }
    try {
      cleanup(attempt, reason)
    } finally {
      closeSession?.invoke()
    }
  }

  private fun cleanup(attempt: Attempt, reason: TransportErrorCode?) {
    attempt.retry?.cancel()
    attempt.timer?.cancel()
    runCatching { attempt.listener?.close() }
    if (reason != null) {
      attempt.worker?.cancel()
      attempt.candidate?.let(connection::abandonCandidate)
      attempt.result.completeExceptionally(TransportException(reason, "TCP upgrade ended"))
    }
    connection.releaseLease(attempt.lease)
  }

  private fun remember(attempt: Attempt, answer: ByteArray? = null) {
    if (history.size < MAX_HISTORY) {
      history[attempt.key] = Ended(hash(attempt.proposal), answer, attempt.old.route.instanceId)
    }
  }

  private fun failCorrelated(
    link: PeerConnection<F>.AttachedLink,
    id: ByteArray,
    code: TransportErrorCode,
    proposal: Boolean = false,
    bytes: ByteArray = byteArrayOf(),
  ) {
    val attempt = synchronized(connection) {
      val current = active?.takeIf { it.id.contentEquals(id) && it.old === link }
      if (current != null) return@synchronized current
      val prior = history[idKey(id)]
      if (prior != null && !proposal) return
      if (!connection.isAttached(link) || link.state != LinkState.Ready) return
      val opcode = if (proposal) UpgradeOpcode.REJECT else UpgradeOpcode.ABORT
      val reserved = history.size + if (active != null) 1 else 0
      val reason = if (prior == null && reserved >= MAX_HISTORY) TransportErrorCode.ERROR_RESOURCE_EXHAUSTED else code
      val limit = control.sharedLimit(link.cipher)
      if (limit < 25) return
      val payload = UpgradeCodecV1.encode(terminal(opcode, id, reason), limit)
      connection.queueUpgrade(link, payload)
      if (prior == null && reserved < MAX_HISTORY) {
        history[idKey(id)] = Ended(hash(bytes), payload, link.route.instanceId)
      }
      null
    }
    if (attempt != null) terminate(attempt, code, notify = true)
  }

  private fun chooseControlRoute(plan: TcpUpgradePlan, route: LinkRoute?): PeerConnection<F>.AttachedLink {
    val ready = connection.upgradeRoutes()
    val listenerLocal = plan.listener.matches(session)
    val impact = endpoint.driver.preflight(plan, listenerLocal)
    val selected = if (route != null) ready.firstOrNull { it.route.instanceId == route.instanceId }
    else if (impact.mayInterrupt || platform != null) {
      ready.firstOrNull { it.route.medium == LinkMedium.BLE } ?: ready.firstOrNull()
    }
    else ready.firstOrNull()
    if (selected == null) failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "No selected ready route")
    checkImpact(plan, listenerLocal, selected, afterArming = false)
    return selected
  }

  private fun checkImpact(
    plan: TcpUpgradePlan,
    listener: Boolean,
    old: PeerConnection<F>.AttachedLink,
    afterArming: Boolean,
  ) {
    checkImpact(endpoint.driver.preflight(plan, listener), listener, old, afterArming)
  }

  private suspend fun permitted(
    attempt: Attempt,
    provider: PlatformTcpDriver,
    afterArming: Boolean,
  ): WirelessAttempt {
    var impact: UpgradeNetworkImpact? = null
    val context = WirelessAttempt(
      session.sessionId, session.peerDeviceId, attempt.key, attempt.generation,
      attempt.plan.localDriver, attempt.plan.mode.wire, attempt.listenerLocal, session.initiator,
      remaining = {
        synchronized(connection) {
          if (active !== attempt || !connection.isLive()) 0
          else (attempt.duration - (endpoint.clock() - attempt.started)).coerceAtLeast(0)
        }
      },
      authorize = {
        synchronized(connection) {
          ensureCurrent(attempt)
          if (!afterArming && !connection.supportsUpgradeControl(attempt.old)) {
            failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Control route lost before preparation")
          }
          checkImpact(checkNotNull(impact), attempt.listenerLocal, attempt.old, afterArming)
        }
      },
    )
    impact = provider.inspect(context)
    context.authorizeSideEffect()
    return context
  }

  private fun checkImpact(
    impact: UpgradeNetworkImpact,
    listener: Boolean,
    old: PeerConnection<F>.AttachedLink,
    afterArming: Boolean,
  ) {
    if (!impact.authorized || !impact.authorizationCurrent()) {
      failUpgrade(TransportErrorCode.ERROR_CANCELLED, "Network operation authorization denied")
    }
    if (!impact.mayInterrupt) return
    val independent = old.route.medium == LinkMedium.BLE && connection.supportsUpgradeControl(old)
    if (!independent && (listener || !impact.credentialsAvailableBeforeInterrupt && !afterArming)) {
      failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "No safe network preparation route")
    }
  }

  private fun negotiate(plan: TcpUpgradePlan, caps: Pair<ByteArray, ByteArray>): Int {
    val local = UpgradeCodecV1.decode(caps.first)
    val remote = UpgradeCodecV1.decode(caps.second)
    val localListens = plan.listener.matches(session)
    val mode = plan.mode
    val localBit = if (localListens) mode.listenerBit else mode.dialerBit
    val remoteBit = if (localListens) mode.dialerBit else mode.listenerBit
    if (local.number(UpgradeTag.MODES) and localBit == 0 || remote.number(UpgradeTag.MODES) and remoteBit == 0 ||
      listOf(local, remote).any { it.number(UpgradeTag.CARRIERS) and 1 == 0 || it.number(UpgradeTag.AUTH) and 1 == 0 }
    ) failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "TCP upgrade unavailable")
    return minOf(local.number(UpgradeTag.GRACE), remote.number(UpgradeTag.GRACE))
  }

  private fun proposalPlan(message: UpgradeMessage): TcpUpgradePlan {
    if (message.number(UpgradeTag.CARRIER) != 1) failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "TCP only")
    val mode = TcpUpgradeMode.entries.single { it.wire == message.number(UpgradeTag.MODE) }
    val listener = UpgradeListener.entries.single { it.wire == message.number(UpgradeTag.LISTENER) }
    return TcpUpgradePlan(mode, listener)
  }

  private fun terminalAllowed(attempt: Attempt, opcode: UpgradeOpcode): Boolean = when (opcode) {
    UpgradeOpcode.REJECT -> attempt.localProposal && attempt.stage == Stage.AwaitAccept
    UpgradeOpcode.ABORT -> attempt.stage != Stage.AwaitAccept
    else -> true
  }

  private fun negotiatedCaps(): Pair<ByteArray, ByteArray> =
    control.transcript() ?: failUpgrade(TransportErrorCode.ERROR_UNSUPPORTED_MODE, "Upgrade profiles differ")

  private fun emit(attempt: Attempt, message: UpgradeMessage): ByteArray =
    encode(attempt.old, attempt.caps, message).also { connection.queueUpgrade(attempt.old, it) }

  private fun encode(
    link: PeerConnection<F>.AttachedLink,
    caps: Pair<ByteArray, ByteArray>,
    message: UpgradeMessage,
  ) = UpgradeCodecV1.encode(message, controlLimit(link, caps))

  private fun controlLimit(link: PeerConnection<F>.AttachedLink, caps: Pair<ByteArray, ByteArray>) = minOf(
    control.receiveLimit(link.cipher), UpgradeCodecV1.decode(caps.first).number(UpgradeTag.MAX_CONTROL),
    UpgradeCodecV1.decode(caps.second).number(UpgradeTag.MAX_CONTROL),
  )

  private fun flightKey(message: UpgradeMessage): Int =
    message.opcode.wireCode * 2 + if (message[UpgradeTag.PHASE] == null) 0 else message.number(UpgradeTag.PHASE)

  private companion object {
    const val ID_BYTES = 16
    const val PREPARATION_MILLIS = 30_000L
    const val RETRY_MILLIS = 1000L
    const val MAX_HISTORY = 256
  }
}

internal fun hash(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

private fun idKey(id: ByteArray): UUID =
  java.nio.ByteBuffer.wrap(id).let { UUID(it.long, it.long) }

internal fun failUpgrade(code: TransportErrorCode, message: String): Nothing = throw TransportException(code, message)

internal class RemoteUpgradeEnded(val code: TransportErrorCode) : Exception()

internal fun isTerminal(opcode: UpgradeOpcode) =
  opcode == UpgradeOpcode.REJECT || opcode == UpgradeOpcode.ABORT || opcode == UpgradeOpcode.TIMEOUT

internal fun proof(opcode: UpgradeOpcode, id: ByteArray, phase: Int, digest: ByteArray): UpgradeMessage =
  upgradeMessage(opcode, id, UpgradeTag.DIGEST to digest, UpgradeTag.PHASE to byteArrayOf(phase.toByte()))

private fun terminal(opcode: UpgradeOpcode, id: ByteArray, reason: TransportErrorCode): UpgradeMessage =
  upgradeMessage(opcode, id, UpgradeTag.REASON to upgradeShort(reason.wireCode))
