package com.betterhv.transport.core.lan

import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.session.PairingKey
import com.betterhv.transport.core.session.PairingKeyStore
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class TicketAuthenticatorTest {
  private val psk = ByteArray(SessionKeys.KEY_BYTES) { (it * 23 + 11).toByte() }
  private val keyId = SessionKeys.keyId(psk)
  private val pairing = PairingKey("tablet", psk)
  private val now = 1_700_000_000_000L
  private val sessionId = ByteArray(SessionKeys.SESSION_ID_BYTES) { (it + 1).toByte() }

  private fun envelope(expiresAt: Long = now + 60_000, nonceSeed: Int = 1): ByteArray =
    SessionTicketCodec.seal(
      psk,
      SessionTicketData(1, sessionId, "phone", "tablet", expiresAt, 39817,
        ByteArray(16) { (it + nonceSeed).toByte() }),
    )

  private fun authenticator(sessionActive: (ByteArray) -> Boolean = { true }) = TicketAuthenticator(
    pairings = PairingKeyStore { id -> if (id == keyId) pairing else null },
    clock = { now },
    sessionActive = sessionActive,
  )

  @Test
  fun acceptsAValidTicketOnlyOnce() {
    val authenticator = authenticator()
    val envelope = envelope()
    assertNotNull(authenticator.authenticate(envelope, "phone"))
    assertNull("the connection nonce must be single use", authenticator.authenticate(envelope, "phone"))
  }

  @Test
  fun rejectsExpiredTicketsAndUnknownSessions() {
    assertNull(authenticator().authenticate(envelope(expiresAt = now), "phone"))
    assertNull(authenticator(sessionActive = { false }).authenticate(envelope(), "phone"))
  }

  @Test
  fun rejectsTicketsForAnotherListenerOrPeer() {
    val authenticator = authenticator()
    assertNull(authenticator.authenticate(envelope(), "another-listener"))
    val foreign = SessionTicketCodec.seal(
      psk,
      SessionTicketData(1, sessionId, "phone", "stranger", now + 60_000, 39817, ByteArray(16) { 9 }),
    )
    assertNull(authenticator.authenticate(foreign, "phone"))
  }
}
