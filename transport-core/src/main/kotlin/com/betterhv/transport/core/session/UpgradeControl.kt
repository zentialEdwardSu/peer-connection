package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.UpgradeProfile
import kotlinx.coroutines.CompletableDeferred

/** Authenticated CAPS and proposal admission, scoped to one session and its first control link. */
internal class UpgradeControl(
  private val profile: UpgradeProfile,
  private val recordLimit: Int,
  initiator: Boolean,
  val onProfileAccepted: () -> Unit = {},
  val log: (String) -> Unit = {},
) {
  private var started = false
  private var localBytes: ByteArray? = null
  private var localControlLimit = UpgradeCodecV1.MAX_BYTES
  private var remote: UpgradeMessage? = null
  private var remoteBytes: ByteArray? = null
  val capsReceived = CompletableDeferred<Unit>()
  private val proposals = UpgradeProposals(initiator)

  @Synchronized
  fun start(cipher: LinkCipher): ByteArray? = start(cipher, 0)

  @Synchronized
  fun start(cipher: LinkCipher, modes: Int): ByteArray? {
    if (started) return null
    val limit = receiveLimit(cipher)
    val caps = upgradeMessage(
      UpgradeOpcode.CAPS, ByteArray(16),
      UpgradeTag.SERVICE to profile.serviceId.encodeToByteArray(),
      UpgradeTag.CODEC to profile.codecId.encodeToByteArray(),
      UpgradeTag.MODES to byteArrayOf(modes.toByte()),
      UpgradeTag.CARRIERS to byteArrayOf(if (modes == 0) 0 else 1),
      UpgradeTag.AUTH to byteArrayOf(if (modes == 0) 0 else 1),
      UpgradeTag.GRACE to upgradeShort(profile.options.graceMillis.toInt()),
      UpgradeTag.MAX_CONTROL to upgradeShort(limit),
    )
    val bytes = UpgradeCodecV1.encode(caps, limit)
    localBytes = bytes
    localControlLimit = limit
    started = true
    return bytes
  }

  fun receiveLimit(cipher: LinkCipher): Int = minOf(UpgradeCodecV1.MAX_BYTES, cipher.maxFrameBytes, recordLimit)

  @Synchronized
  fun sharedLimit(cipher: LinkCipher): Int =
    minOf(receiveLimit(cipher), localControlLimit, remote?.number(UpgradeTag.MAX_CONTROL) ?: UpgradeCodecV1.MAX_BYTES)

  @Synchronized
  fun reassemblyLimit(cipher: LinkCipher, firstControl: Boolean): Int {
    if (remote == null) return receiveLimit(cipher)
    return maxOf(sharedLimit(cipher), if (firstControl) remoteBytes?.size ?: 0 else 0)
  }

  @Synchronized
  fun allowsTickets(): Boolean = remote?.let(::matchesProfile) == true

  @Synchronized
  fun transcript(): Pair<ByteArray, ByteArray>? {
    if (!allowsTickets()) return null
    return (localBytes ?: return null) to (remoteBytes ?: return null)
  }

  @Synchronized
  fun receive(bytes: ByteArray, cipher: LinkCipher): ByteArray? {
    val limit = receiveLimit(cipher)
    val caps = remote
    val sharedLimit = sharedLimit(cipher)
    // A byte-identical CAPS replay still uses the initial local receive limit.
    val message = try {
      UpgradeCodecV1.readEnvelope(bytes, if (bytes.contentEquals(remoteBytes)) limit else sharedLimit)
    } catch (error: UnrecognizedUpgradeOpcode) {
      return unexpectedFlight(error.upgradeId, bytes, error.code, sharedLimit)
    }
    val validationError = validateFields(message)
    return when (message.opcode) {
      UpgradeOpcode.CAPS -> {
        if (validationError != null) throw validationError
        if (remoteBytes == null) {
          remote = message
          remoteBytes = bytes
          capsReceived.complete(Unit)
        } else if (!bytes.contentEquals(remoteBytes)) {
          mismatch("CAPS changed")
        }
        null
      }

      UpgradeOpcode.PROPOSE -> {
        val reason = validationError?.code ?: proposalError(message, caps)
        val rejection = proposals.rejectRemote(message.upgradeId, bytes, reason)
        terminal(UpgradeOpcode.REJECT, message.upgradeId, rejection, sharedLimit)
      }

      UpgradeOpcode.REJECT, UpgradeOpcode.ABORT, UpgradeOpcode.TIMEOUT -> {
        if (validationError != null) throw InvalidUpgradeTerminal(message.opcode, validationError.code)
        null
      }

      else -> {
        val reason = validationError?.code ?: TransportErrorCode.ERROR_PROTOCOL_MISMATCH
        unexpectedFlight(message.upgradeId, bytes, reason, sharedLimit)
      }
    }
  }

  private fun unexpectedFlight(id: ByteArray, bytes: ByteArray, error: TransportErrorCode, limit: Int) =
    proposals.recordUnexpectedFlight(id, bytes, error)?.let { terminal(UpgradeOpcode.ABORT, id, it, limit) }

  private fun validateFields(message: UpgradeMessage): TransportException? = try {
    UpgradeCodecV1.validate(message)
    null
  } catch (error: TransportException) {
    error
  }

  private fun proposalError(message: UpgradeMessage, caps: UpgradeMessage?): TransportErrorCode {
    val grace = caps?.let { minOf(profile.options.graceMillis.toInt(), it.number(UpgradeTag.GRACE)) }
    return if (message.number(UpgradeTag.GRACE) != grace) TransportErrorCode.ERROR_PROTOCOL_MISMATCH
    else TransportErrorCode.ERROR_UNSUPPORTED_MODE
  }

  private fun terminal(opcode: UpgradeOpcode, id: ByteArray, error: TransportErrorCode, limit: Int) =
    if (limit < REJECTION_BYTES) null else UpgradeCodecV1.encode(
      upgradeMessage(opcode, id, UpgradeTag.REASON to upgradeShort(error.wireCode)), limit,
    )

  private fun matchesProfile(caps: UpgradeMessage): Boolean =
    caps[UpgradeTag.SERVICE]?.decodeToString() == profile.serviceId &&
      caps[UpgradeTag.CODEC]?.decodeToString() == profile.codecId

  private companion object {
    const val REJECTION_BYTES = 25
  }
}

/** A correlated terminal message is never answered, even when its fields are invalid. */
internal class InvalidUpgradeTerminal(opcode: UpgradeOpcode, code: TransportErrorCode) :
  TransportException(code, "Invalid upgrade ${opcode.name} (code ${code.wireCode})")

internal fun upgradeMessage(
  opcode: UpgradeOpcode,
  id: ByteArray,
  vararg fields: Pair<UpgradeTag, ByteArray>,
): UpgradeMessage = UpgradeMessage(opcode, id, fields.associate { (tag, bytes) -> tag.wireCode to bytes })

internal fun upgradeShort(number: Int): ByteArray = byteArrayOf((number ushr 8).toByte(), number.toByte())

internal fun mismatch(message: String): Nothing =
  throw TransportException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, message)
