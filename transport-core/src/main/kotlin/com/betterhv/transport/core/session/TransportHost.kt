package com.betterhv.transport.core.session

import com.betterhv.transport.core.pairing.PairingOutcome
import com.betterhv.transport.core.pairing.PairingResponder
import com.betterhv.transport.core.wire.DiscoveryData
import com.betterhv.transport.core.wire.HelloData
import com.betterhv.transport.core.wire.SessionTicketData
import com.betterhv.transport.core.wire.TransportCapabilities

interface TransportHost<F : Any> {
  val deviceId: String
  val commands: CommandRegistry<F>
  fun capabilities(): TransportCapabilities
  fun pairings(): PairingKeyStore
  fun pairingResponder(): PairingResponder? = null
  fun onPaired(outcome: PairingOutcome) = Unit
  fun onPairingFailed(attemptsLeft: Int) = Unit
  fun discovery(boundPort: Int): DiscoveryData? = null
  fun helloPayload(client: HelloData.Client): List<ByteArray> = emptyList()
  fun listenerTicket(client: HelloData.Client, sessionId: ByteArray): SessionTicketData? = null
  fun onSessionChanged(peerDeviceId: String, links: List<String>) = Unit
  fun log(message: String) = Unit
}
