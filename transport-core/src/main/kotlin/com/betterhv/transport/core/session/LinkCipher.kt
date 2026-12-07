package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.codec.MessageIdWindow
import com.betterhv.transport.core.codec.RecordCodec

data class InboundBytes(val streamId: Int, val plaintext: ByteArray)

internal data class InboundRecord(val streamId: Int, val plaintext: ByteArray, val isPipe: Boolean) {
  var isUpgrade: Boolean = false
    private set

  constructor(streamId: Int, plaintext: ByteArray, isPipe: Boolean, isUpgrade: Boolean) :
    this(streamId, plaintext, isPipe) {
    this.isUpgrade = isUpgrade
  }
}

/**
 * Record protection for one physical link of a session.
 *
 * Every link numbers its own messages from 1 under its own key, so frames may travel over BLE and
 * LAN at the same time without sharing a nonce space or a replay window. A link is ordered, so a
 * message's fragments arrive back to back and a gap or interleaving is a protocol error.
 */
class LinkCipher internal constructor(
  private val sessionId: Long,
  private val sendKey: ByteArray,
  private val receiveKey: ByteArray,
  val maxFragmentBody: Int,
  private val config: TransportConfig = TransportConfig.DEFAULT,
) {
  init {
    require(maxFragmentBody > 0) { "Fragment body budget must be positive" }
  }

  private var nextMessageId = 1
  private val window = MessageIdWindow()
  private var pendingId = 0
  private var pendingUpgrade: RecordCodec.Fragment? = null
  private var pendingUpgradeBytes = 0
  private val pending = ArrayList<ByteArray>()

  /** Largest serialized frame that still fits [RecordCodec.MAX_FRAGMENTS] fragments. */
  val maxFrameBytes: Int =
    minOf(RecordCodec.MAX_MESSAGE_BYTES, maxFragmentBody * RecordCodec.MAX_FRAGMENTS - RecordCodec.TAG_BYTES)

  fun seal(streamId: Int, plaintext: ByteArray): List<ByteArray> =
    seal(streamId, plaintext, RecordCodec.FLAG_ENCRYPTED)

  @Synchronized
  internal fun seal(streamId: Int, plaintext: ByteArray, flags: Int): List<ByteArray> {
    if (flags == RecordCodec.UPGRADE_FLAGS && plaintext.size > minOf(maxFrameBytes, UpgradeCodecV1.MAX_BYTES)) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_MESSAGE_TOO_LARGE, "Upgrade control exceeds budget")
    }
    check(nextMessageId < Int.MAX_VALUE) { "Link message counter exhausted" }
    val header = RecordCodec.Header(
      flags = flags,
      keyId = 0,
      sessionId = sessionId,
      streamId = streamId,
      messageId = nextMessageId++,
    )
    return RecordCodec.seal(sendKey, header, plaintext, maxFragmentBody, config = config)
  }

  /** Consumes one record; returns the frame once its last fragment arrived. */
  fun open(record: ByteArray): InboundBytes? = openRecord(record)?.let { InboundBytes(it.streamId, it.plaintext) }

  @Synchronized
  internal fun openRecord(record: ByteArray): InboundRecord? = openRecord(record, upgradeLimit = null)

  @Synchronized
  internal fun openRecord(record: ByteArray, upgradeLimit: Int?): InboundRecord? {
    val upgrade = RecordCodec.hasUpgradeFlag(record)
    if (upgrade) checkUpgradeSize(record, upgradeLimit)
    val fragment = RecordCodec.parse(record, config)
    val header = fragment.header
    if (upgrade || pendingUpgrade != null) checkUpgradeHeader(fragment, upgrade)
    if (!header.isEncrypted || header.isHello) {
      throw RecordCodec.RecordException(
        TransportErrorCode.ERROR_PROTOCOL_MISMATCH,
        "Handshake record on an established link",
      )
    }
    if (header.isPipe && header.streamId <= 0) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Invalid pipe stream id")
    }
    if (header.sessionId != sessionId) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Record for another session")
    }
    if (fragment.index == 0) {
      if (pending.isNotEmpty()) {
        pending.clear()
        throw RecordCodec.RecordException(
          TransportErrorCode.ERROR_REPLAY_REJECTED,
          "Interleaved message ${header.messageId}",
        )
      }
      if (header.messageId <= window.last()) {
        throw RecordCodec.RecordException(
          TransportErrorCode.ERROR_REPLAY_REJECTED,
          "Replayed message ${header.messageId}",
        )
      }
      pendingId = header.messageId
    } else if (pending.size != fragment.index || header.messageId != pendingId) {
      pending.clear()
      throw RecordCodec.RecordException(
        TransportErrorCode.ERROR_REPLAY_REJECTED,
        "Out-of-order fragment ${fragment.index} for ${header.messageId}",
      )
    }
    if (upgrade) {
      pendingUpgrade = pendingUpgrade ?: fragment
      pendingUpgradeBytes += fragment.body.size
    }
    pending += record
    if (pending.size < fragment.count) return null
    val records = pending.toList()
    pending.clear()
    pendingUpgrade = null
    pendingUpgradeBytes = 0
    val plaintext = try {
      RecordCodec.open(receiveKey, records, config)
    } catch (error: RecordCodec.RecordException) {
      if (!upgrade || error.code != TransportErrorCode.ERROR_AUTHENTICATION_FAILED) throw error
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_INTEGRITY_FAILED, "Upgrade authentication failed")
    }
    window.accept(header.messageId)
    return InboundRecord(header.streamId, plaintext, header.isPipe, upgrade)
  }

  private fun checkUpgradeSize(record: ByteArray, limit: Int?) {
    if (limit == null) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Upgrade was not negotiated")
    }
    val bodyBytes = record.size - RecordCodec.HEADER_BYTES
    if (bodyBytes > maxFragmentBody || bodyBytes > limit + RecordCodec.TAG_BYTES - pendingUpgradeBytes) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_MESSAGE_TOO_LARGE, "Upgrade fragments exceed budget")
    }
  }

  private fun checkUpgradeHeader(fragment: RecordCodec.Fragment, upgrade: Boolean) {
    val header = fragment.header
    if (header.sessionId != sessionId) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_AUTHENTICATION_FAILED, "Upgrade for another session")
    }
    if (header.streamId != 0 || header.keyId != 0) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Invalid upgrade route")
    }
    val previous = pendingUpgrade
    if (previous != null && (previous.header != header || previous.count != fragment.count) ||
      !upgrade || previous == null && pending.isNotEmpty()
    ) {
      throw RecordCodec.RecordException(TransportErrorCode.ERROR_REPLAY_REJECTED, "Interleaved upgrade fragments")
    }
  }
}
