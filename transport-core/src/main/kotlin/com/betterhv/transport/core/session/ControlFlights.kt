package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.pairing.PairingRecords
import com.betterhv.transport.core.wire.PairingData
import com.betterhv.transport.core.wire.PairingMessage
import com.betterhv.transport.core.wire.WireCodec

internal class ControlFlights(
  private val link: RecordLink,
  private val codec: WireCodec<*>,
  private val config: TransportConfig,
) {
  suspend fun send(records: List<ByteArray>) = records.forEach { link.send(it) }

  suspend fun sendPairing(message: PairingMessage, response: Boolean, messageId: Int) {
    send(
      PairingRecords.encode(
        message, response, messageId, link.maxRecordBytes - RecordCodec.HEADER_BYTES, codec, config,
      ),
    )
  }

  suspend fun receivePairing(): PairingMessage {
    val reassembler = PairingRecords.Reassembler(codec, config)
    while (true) reassembler.add(next())?.let { return it }
  }

  suspend fun receiveHello(): List<ByteArray> {
    // A reused callback link can still carry records from the preceding established session.
    while (true) {
      val record = next()
      val fragment = RecordCodec.parse(record, config)
      if (!fragment.header.isHello && !fragment.header.isPairing) continue
      return receiveHello(record)
    }
  }

  suspend fun receiveHello(first: ByteArray): List<ByteArray> {
    if (PairingRecords.isPairingRecord(first, config)) {
      val reassembler = PairingRecords.Reassembler(codec, config)
      var message = reassembler.add(first)
      while (message == null) message = reassembler.add(next())
      val rejection = message.data as? PairingData.Result ?: throw protocolError()
      val code = rejection.error
      val retryable = code == TransportErrorCode.ERROR_CLOCK_SKEW
      throw HandshakeException(code, "Handshake rejected: $code", retryable)
    }
    val fragment = RecordCodec.parse(first, config)
    if (!fragment.header.isHello || fragment.index != 0) throw protocolError()
    return List(fragment.count) { if (it == 0) first else next() }
  }

  suspend fun next(): ByteArray = link.receive()
    ?: throw TransportException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Control link closed")

  private fun protocolError() =
    TransportException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Expected a handshake flight")
}

internal fun <F : Any> routedConnection(
  session: ProtocolSession,
  scope: kotlinx.coroutines.CoroutineScope,
  codec: WireCodec<F>,
  registry: CommandRegistry<F>,
  onClosed: (PeerConnection<F>) -> Unit = {},
): PeerConnection<F> {
  lateinit var connection: PeerConnection<F>
  val router = CommandRouter(codec, registry) {
    PeerContext(session.peerDeviceId, session.sessionId, connection.links, connection.scope)
  }
  connection = PeerConnection(session, scope, codec, router, router::onNotification, onClosed)
  return connection
}
