package com.betterhv.transport.core.wire

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.codec.RecordCodec
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

data class BinaryFrame(val tag: Int, val payload: ByteArray = byteArrayOf())

/** Length-delimited big-endian encoding for applications that supply their own frame payloads. */
object DefaultBinaryWireCodec : WireCodec<BinaryFrame> {
  const val PING = 1
  const val ERROR = 2
  const val RESET = 3

  override fun encodeFrame(frame: BinaryFrame): ByteArray = output {
    writeInt(frame.tag)
    write(frame.payload)
  }

  override fun decodeFrame(bytes: ByteArray): BinaryFrame = input(bytes) {
    BinaryFrame(readInt(), ByteArray(available()).also(::readFully))
  }

  override fun tagOf(frame: BinaryFrame): Int = frame.tag
  override fun pingFrame(sentAtMs: Long): BinaryFrame = BinaryFrame(PING, output { writeLong(sentAtMs) })
  override fun isPing(frame: BinaryFrame): Boolean = frame.tag == PING
  override fun errorFrame(code: TransportErrorCode, message: String): BinaryFrame =
    BinaryFrame(ERROR, output { writeError(WireError(code, message)) })
  override fun resetFrame(code: TransportErrorCode, message: String, retryable: Boolean): BinaryFrame =
    BinaryFrame(RESET, output { writeError(WireError(code, message, retryable)) })
  override fun extractError(frame: BinaryFrame): WireError? =
    if (frame.tag == ERROR) input(frame.payload) { readError() } else null
  override fun extractReset(frame: BinaryFrame): WireError? =
    if (frame.tag == RESET) input(frame.payload) { readError() } else null

  override fun encodeClientHello(hello: HelloData.Client): ByteArray = output {
    writeInt(hello.major)
    writeInt(hello.minorMin)
    writeInt(hello.minorMax)
    text(hello.deviceId)
    writeLong(hello.clientTimeMs)
    writeCapabilities(hello.capabilities)
    optional(hello.requestPayload) { blob(it) }
    writeInt(hello.maxRecordBytes)
    optional(hello.listenerTicket) { writeTicket(it) }
    blob(hello.resumeToken)
  }

  override fun decodeClientHello(bytes: ByteArray): HelloData.Client = input(bytes) {
    HelloData.Client(
      readInt(), readInt(), readInt(), text(), readLong(), readCapabilities(),
      optional { blob() }, readInt(), optional { readTicket() }, blob(),
    )
  }

  override fun encodeServerHello(hello: HelloData.Server): ByteArray = output {
    writeInt(hello.major)
    writeInt(hello.minor)
    blob(hello.sessionId)
    blob(hello.serverNonce)
    writeCapabilities(hello.capabilities)
    writeInt(hello.offersPayload.size)
    hello.offersPayload.forEach { blob(it) }
    writeInt(hello.acceptedFeatures)
    writeInt(hello.keepaliveMs)
    writeLong(hello.serverTimeMs)
    optional(hello.listenerTicket) { writeTicket(it) }
    optional(hello.rejection) { writeError(it) }
  }

  override fun decodeServerHello(bytes: ByteArray): HelloData.Server = input(bytes) {
    HelloData.Server(
      readInt(), readInt(), blob(), blob(), readCapabilities(), List(count()) { blob() },
      readInt(), readInt(), readLong(), optional { readTicket() }, optional { readError() },
    )
  }

  override fun encodePairing(message: PairingMessage): ByteArray = output {
    writeByte(
      when (message.data) {
        is PairingData.Init -> 1
        is PairingData.Challenge -> 2
        is PairingData.Confirm -> 3
        is PairingData.Result -> 4
      },
    )
    write(message.transcript(DefaultBinaryWireCodec))
  }

  override fun decodePairing(bytes: ByteArray): PairingMessage = input(bytes) {
    val type = readUnsignedByte()
    val raw = ByteArray(available()).also(::readFully)
    val data = input(raw) {
      when (type) {
        1 -> PairingData.Init(text(), text(), blob())
        2 -> PairingData.Challenge(text(), text(), blob(), blob())
        3 -> PairingData.Confirm(blob())
        4 -> PairingData.Result(blob(), TransportErrorCode.fromWireCode(readInt()), readInt())
        else -> error("Unknown pairing type $type")
      }
    }
    PairingMessage(data, raw)
  }

  override fun pairingTranscript(message: PairingData): ByteArray = output {
    when (message) {
      is PairingData.Init -> {
        text(message.deviceId)
        text(message.deviceName)
        blob(message.clientPublic)
      }

      is PairingData.Challenge -> {
        text(message.deviceId)
        text(message.deviceName)
        blob(message.salt)
        blob(message.serverPublic)
      }

      is PairingData.Confirm -> blob(message.clientProof)
      is PairingData.Result -> {
        blob(message.serverProof)
        writeInt(message.error.wireCode)
        writeInt(message.attemptsLeft)
      }
    }
  }

  override fun encodeTicket(ticket: SessionTicketData): ByteArray = output { writeTicket(ticket) }
  override fun decodeTicket(bytes: ByteArray): SessionTicketData = input(bytes) { readTicket() }

  override fun encodeDiscovery(discovery: DiscoveryData): ByteArray = output {
    writeInt(discovery.major)
    blob(discovery.identityHash)
    writeInt(discovery.flags)
    blob(discovery.connectableAddress)
    writeInt(discovery.features)
    writeInt(discovery.tcpPort)
    text(discovery.deviceName)
    blob(discovery.probeNonce)
    blob(discovery.extraPayload)
  }

  override fun decodeDiscovery(bytes: ByteArray): DiscoveryData = input(bytes) {
    DiscoveryData(readInt(), blob(), readInt(), blob(), readInt(), readInt(), text(), blob(), blob())
  }

  private fun DataOutputStream.writeTicket(ticket: SessionTicketData) {
    writeInt(ticket.version)
    blob(ticket.sessionId)
    text(ticket.listenerDeviceId)
    text(ticket.peerDeviceId)
    writeLong(ticket.expiresAtMs)
    writeInt(ticket.listenerPort)
    blob(ticket.connectionNonce)
  }

  private fun DataInputStream.readTicket(): SessionTicketData =
    SessionTicketData(readInt(), blob(), text(), text(), readLong(), readInt(), blob())

  private fun DataOutputStream.writeCapabilities(value: TransportCapabilities) {
    writeInt(value.transports)
    optional(value.lan) { writeEndpoint(it) }
    optional(value.p2p) {
      text(it.ssid)
      blob(it.groupOwnerIp)
      writeInt(it.port)
      writeInt(it.band)
      writeInt(it.state)
      text(it.passphrase)
    }
    blob(value.ssidFingerprint)
    writeInt(value.maxStreams)
    writeInt(value.maxRecordBytes)
    writeLong(value.maxInflightBytes)
    writeInt(value.features)
    writeInt(value.lanCandidates.size)
    value.lanCandidates.forEach { writeEndpoint(it) }
    text(value.deviceName)
    blob(value.extraCapabilities)
  }

  private fun DataInputStream.readCapabilities(): TransportCapabilities = TransportCapabilities(
    readInt(), optional { readEndpoint() },
    optional { P2pGroupInfo(text(), blob(), readInt(), readInt(), readInt(), text()) },
    blob(), readInt(), readInt(), readLong(), readInt(), List(count()) { readEndpoint() }, text(), blob(),
  )

  private fun DataOutputStream.writeEndpoint(value: TransportEndpoint) {
    text(value.host)
    writeInt(value.port)
  }

  private fun DataInputStream.readEndpoint(): TransportEndpoint = TransportEndpoint(text(), readInt())

  private fun DataOutputStream.writeError(error: WireError) {
    writeInt(error.code.wireCode)
    text(error.message)
    writeBoolean(error.retryable)
  }

  private fun DataInputStream.readError(): WireError =
    WireError(TransportErrorCode.fromWireCode(readInt()), text(), readBoolean())

  private fun DataOutputStream.blob(bytes: ByteArray) {
    writeInt(bytes.size)
    write(bytes)
  }

  private fun DataInputStream.blob(): ByteArray {
    val size = readInt()
    require(size in 0..available())
    return ByteArray(size).also(::readFully)
  }

  private fun DataOutputStream.text(value: String) = blob(value.encodeToByteArray())
  private fun DataInputStream.text(): String = blob().decodeToString()

  private fun DataInputStream.count(): Int = readInt().also { require(it in 0..available() / Int.SIZE_BYTES) }

  private fun <T> DataOutputStream.optional(value: T?, write: (T) -> Unit) {
    writeBoolean(value != null)
    if (value != null) write(value)
  }

  private fun <T> DataInputStream.optional(read: () -> T): T? = if (readBoolean()) read() else null

  private fun output(write: DataOutputStream.() -> Unit): ByteArray {
    val bytes = ByteArrayOutputStream()
    DataOutputStream(bytes).use(write)
    return bytes.toByteArray()
  }

  private fun <T> input(bytes: ByteArray, read: DataInputStream.() -> T): T {
    require(bytes.size <= RecordCodec.MAX_MESSAGE_BYTES)
    return DataInputStream(ByteArrayInputStream(bytes)).use {
      read(it).also { _ -> require(it.available() == 0) }
    }
  }
}
