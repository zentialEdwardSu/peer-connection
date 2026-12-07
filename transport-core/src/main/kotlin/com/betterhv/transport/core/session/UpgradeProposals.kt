package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportErrorCode.ERROR_BUSY
import com.betterhv.transport.core.TransportErrorCode.ERROR_PROTOCOL_MISMATCH
import com.betterhv.transport.core.TransportErrorCode.ERROR_RESOURCE_EXHAUSTED
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Session-local proposal arbitration and replay state. A rejected proposal retains only its digest
 * and outcome. The owner serializes events. M1a has no driver and always supplies an admission error.
 */
internal class UpgradeProposals(private val initiator: Boolean) {
  private data class Id(val high: Long, val low: Long)
  private data class Key(val id: Id, val local: Boolean)
  private class Entry(val digest: ByteArray, var error: TransportErrorCode? = null)
  private val history = mutableMapOf<Key, Entry>()
  private var active: Key? = null

  fun rejectRemote(id: ByteArray, bytes: ByteArray, error: TransportErrorCode): TransportErrorCode =
    checkNotNull(propose(id, bytes, local = false, admissionError = error))

  fun recordUnexpectedFlight(id: ByteArray, bytes: ByteArray, error: TransportErrorCode): TransportErrorCode? {
    val key = key(id, local = false)
    if (history.containsKey(key) || history.containsKey(key.copy(local = true)) || history.size >= MAX_HISTORY) {
      return null
    }
    return rejectRemote(id, bytes, error)
  }

  fun propose(
    id: ByteArray,
    bytes: ByteArray,
    local: Boolean,
    admissionError: TransportErrorCode? = null,
  ): TransportErrorCode? {
    val key = key(id, local)
    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
    history[key]?.let { return if (it.digest.contentEquals(digest)) it.error else ERROR_PROTOCOL_MISMATCH }
    if (history.size >= MAX_HISTORY) return ERROR_RESOURCE_EXHAUSTED
    val decision = admissionError ?: arbitrate(key)
    history[key] = Entry(digest, decision)
    if (decision == null) active = key
    return decision
  }

  private fun arbitrate(proposed: Key): TransportErrorCode? {
    val current = active ?: return if (history.containsKey(proposed.copy(local = !proposed.local))) ERROR_BUSY else null
    if (current.local == proposed.local) return ERROR_BUSY
    if (current.id == proposed.id) {
      finish(current, ERROR_BUSY)
      return ERROR_BUSY
    }
    if (proposed.local != initiator) return ERROR_BUSY
    finish(current, ERROR_BUSY)
    return null
  }

  fun isActive(id: ByteArray, local: Boolean): Boolean = active == key(id, local)

  fun finish(id: ByteArray, local: Boolean, error: TransportErrorCode): Boolean {
    val key = key(id, local)
    if (active != key) return false
    finish(key, error)
    return true
  }

  private fun finish(key: Key, error: TransportErrorCode) {
    history.getValue(key).error = error
    active = null
  }

  private fun key(id: ByteArray, local: Boolean): Key {
    val bytes = ByteBuffer.wrap(id)
    return Key(Id(bytes.long, bytes.long), local)
  }

  private companion object {
    const val MAX_HISTORY = 256
  }
}
