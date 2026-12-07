package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.codec.RecordCodec

/** Owns the candidate reader and writer until the commit ACK crosses this exact link. */
internal class CandidateExchange(
  private val link: RecordLink,
  private val cipher: LinkCipher,
  private val id: ByteArray,
  private val limit: Int,
  private val checkCurrent: () -> Unit,
) {
  private class Flight(val bytes: ByteArray, val message: UpgradeMessage)

  suspend fun commit(binding: ByteArray, listener: Boolean, proposer: Boolean): Pair<ByteArray, ByteArray>? {
    val attach = proof(UpgradeOpcode.ATTACH, id, if (listener) 1 else 0, binding)
    if (!listener) send(attach)
    val attachment = receive()
    verifyProof(attachment.message, UpgradeOpcode.ATTACH, if (listener) 0 else 1, binding)
    if (listener) send(attach)

    val challenge = TransportCrypto.randomBytes(16)
    send(probe(challenge, 0))
    var echoReceived: ByteArray? = null
    var challengeReceived: Flight? = null
    var pendingCommit: Flight? = null
    while (echoReceived == null || challengeReceived == null) {
      val incoming = receive()
      when (incoming.message.opcode) {
        UpgradeOpcode.ATTACH -> {
          if (!attachment.bytes.contentEquals(incoming.bytes)) mismatch("Unexpected ATTACH")
          if (listener) send(attach)
        }

        UpgradeOpcode.PROBE -> {
          val nonce = checkNotNull(incoming.message[UpgradeTag.NONCE])
          if (incoming.message.number(UpgradeTag.PHASE) == 0) {
            if (challengeReceived?.bytes?.contentEquals(incoming.bytes) == false) mismatch("PROBE changed")
            send(probe(nonce, 1))
            challengeReceived = incoming
          } else {
            if (!nonce.contentEquals(challenge)) bindingFailure("Probe challenge did not match")
            if (echoReceived?.contentEquals(incoming.bytes) == false) mismatch("PROBE echo changed")
            echoReceived = incoming.bytes
          }
        }

        UpgradeOpcode.COMMIT -> {
          if (proposer) mismatch("Unexpected COMMIT")
          verifyProof(incoming.message, UpgradeOpcode.COMMIT, 0, binding)
          if (pendingCommit?.bytes?.contentEquals(incoming.bytes) == false) mismatch("COMMIT changed")
          pendingCommit = incoming
        }

        else -> mismatch("Unexpected candidate flight")
      }
    }
    if (proposer) send(proof(UpgradeOpcode.COMMIT, id, 0, binding))
    val remoteCommit = pendingCommit ?: awaitCommit(
      attachment.bytes, attach.takeIf { listener }, challengeReceived.bytes, echoReceived,
    )
    verifyProof(remoteCommit.message, UpgradeOpcode.COMMIT, if (proposer) 1 else 0, binding)
    if (proposer) return null
    val ack = send(proof(UpgradeOpcode.COMMIT, id, 1, binding))
    return remoteCommit.bytes to ack
  }

  private suspend fun awaitCommit(
    attachment: ByteArray,
    attachmentAck: UpgradeMessage?,
    remoteProbe: ByteArray,
    expectedEcho: ByteArray,
  ): Flight {
    while (true) {
      val incoming = receive()
      when (incoming.message.opcode) {
        UpgradeOpcode.COMMIT -> return incoming
        UpgradeOpcode.ATTACH -> {
          if (!attachment.contentEquals(incoming.bytes)) mismatch("Unexpected ATTACH")
          attachmentAck?.let { send(it) }
        }
        UpgradeOpcode.PROBE -> {
          val nonce = checkNotNull(incoming.message[UpgradeTag.NONCE])
          if (incoming.message.number(UpgradeTag.PHASE) == 0) {
            if (!remoteProbe.contentEquals(incoming.bytes)) mismatch("PROBE changed")
            send(probe(nonce, 1))
          } else if (!expectedEcho.contentEquals(incoming.bytes)) mismatch("PROBE echo changed")
        }
        else -> mismatch("Expected COMMIT on the candidate")
      }
    }
  }

  private suspend fun receive(): Flight {
    while (true) {
      checkCurrent()
      val record = link.receive()
        ?: failUpgrade(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Candidate closed")
      checkCurrent()
      val decoded = cipher.openRecord(record, limit) ?: continue
      if (!decoded.isUpgrade) mismatch("Business record before candidate commit")
      val parsed = UpgradeCodecV1.readEnvelope(decoded.plaintext, limit)
      if (isTerminal(parsed.opcode)) {
        val reason = try {
          UpgradeCodecV1.validate(parsed)
          if (!parsed.upgradeId.contentEquals(id)) TransportErrorCode.ERROR_AUTHENTICATION_FAILED
          else if (parsed.opcode == UpgradeOpcode.REJECT) TransportErrorCode.ERROR_PROTOCOL_MISMATCH
          else parsed.reason()
        } catch (invalid: TransportException) {
          invalid.code
        }
        throw RemoteUpgradeEnded(reason)
      }
      UpgradeCodecV1.validate(parsed)
      if (!parsed.upgradeId.contentEquals(id)) bindingFailure("Candidate upgrade ID mismatch")
      return Flight(decoded.plaintext, parsed)
    }
  }

  private suspend fun send(message: UpgradeMessage): ByteArray {
    checkCurrent()
    val bytes = UpgradeCodecV1.encode(message, limit)
    for (record in cipher.seal(0, bytes, RecordCodec.UPGRADE_FLAGS)) link.send(record)
    checkCurrent()
    return bytes
  }

  private fun probe(nonce: ByteArray, phase: Int) =
    upgradeMessage(UpgradeOpcode.PROBE, id, UpgradeTag.NONCE to nonce, UpgradeTag.PHASE to byteArrayOf(phase.toByte()))

  private fun verifyProof(message: UpgradeMessage, opcode: UpgradeOpcode, phase: Int, binding: ByteArray) {
    if (message.opcode != opcode || message.number(UpgradeTag.PHASE) != phase) mismatch("Unexpected candidate proof")
    if (!binding.contentEquals(message[UpgradeTag.DIGEST])) bindingFailure("Candidate transcript mismatch")
  }

  private fun bindingFailure(message: String): Nothing =
    failUpgrade(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, message)
}
