package com.betterhv.transport.core.lan

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.wire.DefaultBinaryWireCodec
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.WireCodec
import com.betterhv.transport.core.session.PairingKeyStore

/**
 * Validates a sealed LAN ticket and enforces single use of its connection nonce.
 *
 * The ticket is only accepted for the paired peer it names and for the listener it was issued by;
 * expiry is evaluated against the local clock. Failures return null so callers can close the
 * socket without leaking which check failed.
 */
class TicketAuthenticator(
  private val pairings: PairingKeyStore,
  private val clock: () -> Long = System::currentTimeMillis,
  private val nonceCapacity: Int = 128,
  private val codec: WireCodec<*> = DefaultBinaryWireCodec,
  private val config: TransportConfig = TransportConfig.DEFAULT,
  private val sessionActive: (ByteArray) -> Boolean = { true },
) {
  init {
    require(nonceCapacity > 0)
  }

  private val usedNonces = object : LinkedHashMap<String, Long>(nonceCapacity, 0.75f, true) {
    override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean =
      size > nonceCapacity
  }

  @Synchronized
  fun authenticate(envelope: ByteArray, listenerDeviceId: String): SessionTicketData? =
    authenticate(envelope, listenerDeviceId) { true }

  @Synchronized
  internal fun authenticate(
    envelope: ByteArray,
    listenerDeviceId: String,
    claim: (SessionTicketData) -> Boolean,
  ): SessionTicketData? {
    val keyId = SessionTicketCodec.keyId(envelope) ?: return null
    val pairing = pairings.resolve(keyId) ?: return null
    val ticket = runCatching { SessionTicketCodec.open(pairing.psk, envelope, codec, config) }.getOrNull()
      ?: return null
    if (ticket.version != SessionTicketCodec.VERSION || ticket.expiresAtMs <= clock()) return null
    if (ticket.listenerDeviceId != listenerDeviceId) return null
    if (ticket.peerDeviceId != pairing.deviceId) return null
    if (!sessionActive(ticket.sessionId)) return null
    val nonce = ticket.connectionNonce
    if (nonce.size != NONCE_BYTES) return null
    val key = nonce.joinToString("") { "%02x".format(it) }
    if (usedNonces[key] != null || !claim(ticket)) return null
    usedNonces[key] = clock()
    return ticket
  }

  @Synchronized
  fun reset() {
    usedNonces.clear()
  }

  private companion object {
    const val NONCE_BYTES = 16
  }
}
