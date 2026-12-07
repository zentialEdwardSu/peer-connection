package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.TransportException
import com.betterhv.transport.core.codec.RecordCodec
import com.betterhv.transport.core.pairing.PairingRecords
import com.betterhv.transport.core.wire.PairingData
import com.betterhv.transport.core.wire.PairingMessage
import com.betterhv.transport.core.wire.TransportCapabilities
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

  suspend fun receivePairing(first: ByteArray? = null): PairingMessage {
    val reassembler = PairingRecords.Reassembler(codec, config)
    var current = first
    while (true) {
      val record = current ?: next()
      current = null
      rejectPreauthenticationUpgrade(record)
      if (!PairingRecords.isPairingRecord(record, config)) continue
      reassembler.add(record)?.let { return it }
    }
  }

  suspend fun receiveHello(expectResponse: Boolean = true): List<ByteArray> =
    collectHello(first = null, expectResponse = expectResponse)

  suspend fun receiveHello(first: ByteArray, expectResponse: Boolean = false): List<ByteArray> =
    collectHello(first = first, expectResponse = expectResponse)

  private suspend fun collectHello(first: ByteArray?, expectResponse: Boolean): List<ByteArray> {
    val reply = ArrayList<ByteArray>()
    val pairingReassembler = PairingRecords.Reassembler(codec, config)
    var expectedCount = 0
    var current = first
    while (true) {
      val record = current ?: next()
      current = null
      rejectPreauthenticationUpgrade(record)
      if (expectResponse && PairingRecords.isPairingRecord(record, config)) {
        val message = pairingReassembler.add(record) ?: continue
        val rejection = message.data as? PairingData.Result ?: throw protocolError()
        val code = rejection.error
        val retryable = code == TransportErrorCode.ERROR_CLOCK_SKEW
        throw HandshakeException(code, "Handshake rejected: $code", retryable)
      }
      val fragment = RecordCodec.parse(record, config)
      if (!fragment.header.isHello || fragment.header.isResponse != expectResponse) continue
      if (fragment.index == 0) {
        reply.clear()
        expectedCount = fragment.count
      } else if (reply.isEmpty() || fragment.index != reply.size || fragment.count != expectedCount) {
        reply.clear()
        expectedCount = 0
        continue
      }
      reply += record
      if (reply.size == expectedCount) return reply.toList()
    }
  }

  suspend fun next(): ByteArray = link.receive()
    ?: throw TransportException(TransportErrorCode.ERROR_CONNECTION_REFUSED, "Control link closed")

  private fun rejectPreauthenticationUpgrade(record: ByteArray) {
    if (RecordCodec.hasUpgradeFlag(record)) {
      runCatching { link.close() }
      throw protocolError()
    }
  }

  private fun protocolError() =
    TransportException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Expected a handshake flight")
}

internal fun <F : Any> routedConnection(
  session: ProtocolSession,
  scope: kotlinx.coroutines.CoroutineScope,
  codec: WireCodec<F>,
  registry: CommandRegistry<F>,
  keepaliveMillis: Long = PeerConnection.DEFAULT_KEEPALIVE_MILLIS,
  halfOpenMillis: Long = PeerConnection.DEFAULT_HALF_OPEN_MILLIS,
  onClosed: (PeerConnection<F>) -> Unit = {},
): PeerConnection<F> {
  lateinit var connection: PeerConnection<F>
  fun context(): PeerContext =
    PeerContext(session.peerDeviceId, session.sessionId, connection.links, connection.scope)
  val router = CommandRouter(codec, registry, ::context)
  connection = PeerConnection(
    session, scope, codec, router, router::onNotification, onClosed,
    keepaliveMillis = keepaliveMillis,
    halfOpenMillis = halfOpenMillis,
    resolvePipeHandler = { name ->
      registry.pipes[name]?.let { handler -> { pipe: DataPipe -> handler(context(), pipe) } }
    },
  )
  return connection
}

internal fun TransportCapabilities.withDataPipes(enabled: Boolean): TransportCapabilities =
  copy(features = if (enabled) features or FEATURE_DATA_PIPE else features and FEATURE_DATA_PIPE.inv())
