package io.peerconnection.android

import java.io.IOException

/** A V5 failure that applications can handle without parsing an error message. */
sealed class AndroidPeerException(message: String) : IOException(message) {
  class InvitationUnavailable internal constructor(message: String) : AndroidPeerException(message)
  class UntrustedPeer internal constructor(message: String) : AndroidPeerException(message)
  class Disconnected internal constructor(message: String) : AndroidPeerException(message)
  class StoreInUse internal constructor(message: String) : AndroidPeerException(message)
  class Rejected internal constructor(val code: Int, val peerMessage: String) :
    AndroidPeerException("Peer rejected the operation ($code): $peerMessage")
}
