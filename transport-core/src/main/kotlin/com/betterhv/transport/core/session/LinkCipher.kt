package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.codec.MessageIdWindow
import com.betterhv.transport.core.codec.RecordCodec

data class InboundBytes(val streamId: Int, val plaintext: ByteArray)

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
  private val pending = ArrayList<ByteArray>()

  /** Largest serialized frame that still fits [RecordCodec.MAX_FRAGMENTS] fragments. */
  val maxFrameBytes: Int =
    minOf(RecordCodec.MAX_MESSAGE_BYTES, maxFragmentBody * RecordCodec.MAX_FRAGMENTS - RecordCodec.TAG_BYTES)

  @Synchronized
  fun seal(streamId: Int, plaintext: ByteArray): List<ByteArray> {
    val header = RecordCodec.Header(
      flags = RecordCodec.FLAG_ENCRYPTED,
      keyId = 0,
      sessionId = sessionId,
      streamId = streamId,
      messageId = nextMessageId++,
    )
    return RecordCodec.seal(sendKey, header, plaintext, maxFragmentBody, config = config)
  }

  /** Consumes one record; returns the frame once its last fragment arrived. */
  @Synchronized
  fun open(record: ByteArray): InboundBytes? {
    val fragment = RecordCodec.parse(record, config)
    val header = fragment.header
    if (!header.isEncrypted || header.isHello) {
      throw RecordCodec.RecordException(
        TransportErrorCode.ERROR_PROTOCOL_MISMATCH,
        "Handshake record on an established link",
      )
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
    pending += record
    if (pending.size < fragment.count) return null
    val records = pending.toList()
    pending.clear()
    val plaintext = RecordCodec.open(receiveKey, records, config)
    window.accept(header.messageId)
    return InboundBytes(header.streamId, plaintext)
  }
}
