package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.codec.RecordCodec
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

const val FEATURE_DATA_PIPE: Int = 1 shl 30

sealed interface PipeFrame {
  data class Open(val name: String, val initialWindow: Int) : PipeFrame
  data class Accept(val initialWindow: Int) : PipeFrame
  data class Data(val bytes: ByteArray) : PipeFrame {
    override fun equals(other: Any?): Boolean = other is Data && bytes.contentEquals(other.bytes)
    override fun hashCode(): Int = bytes.contentHashCode()
  }
  data class Window(val delta: Int) : PipeFrame
  data object Fin : PipeFrame
  data class Reset(val code: TransportErrorCode) : PipeFrame
}

object PipeCodec {
  const val MAX_NAME_BYTES = 128
  const val DATA_HEADER_BYTES = 1
  private const val INT_FRAME_BYTES = 1 + Int.SIZE_BYTES
  private const val RESET_BYTES = 1 + Short.SIZE_BYTES
  private const val OPEN: Byte = 1
  private const val ACCEPT: Byte = 2
  private const val DATA: Byte = 3
  private const val WINDOW: Byte = 4
  private const val FIN: Byte = 5
  private const val RESET: Byte = 6

  internal fun validName(name: String): Boolean =
    name.isNotBlank() && encodeUtf8Strict(name)?.size in 1..MAX_NAME_BYTES

  fun encode(frame: PipeFrame): ByteArray = when (frame) {
    is PipeFrame.Open -> {
      val nameBytes = requireNotNull(encodeUtf8Strict(frame.name)) { "Invalid UTF-8 pipe name" }
      require(frame.name.isNotBlank() && nameBytes.size in 1..MAX_NAME_BYTES)
      encodeInt(OPEN, frame.initialWindow, nameBytes)
    }
    is PipeFrame.Accept -> encodeInt(ACCEPT, frame.initialWindow)
    is PipeFrame.Data -> {
      require(frame.bytes.isNotEmpty())
      byteArrayOf(DATA) + frame.bytes
    }
    is PipeFrame.Window -> encodeInt(WINDOW, frame.delta)
    PipeFrame.Fin -> byteArrayOf(FIN)
    is PipeFrame.Reset -> ByteBuffer.allocate(RESET_BYTES).put(RESET).putShort(frame.code.wireCode.toShort()).array()
  }

  fun decode(bytes: ByteArray): PipeFrame = when (bytes.firstOrNull()) {
    OPEN -> decodeOpen(bytes)
    ACCEPT -> PipeFrame.Accept(decodeInt(bytes))
    DATA -> {
      validate(bytes.size > DATA_HEADER_BYTES)
      PipeFrame.Data(bytes.copyOfRange(DATA_HEADER_BYTES, bytes.size))
    }
    WINDOW -> PipeFrame.Window(decodeInt(bytes))
    FIN -> {
      validate(bytes.size == 1)
      PipeFrame.Fin
    }
    RESET -> decodeReset(bytes)
    else -> throw malformed()
  }

  private fun encodeUtf8Strict(text: String): ByteArray? = try {
    val buffer = Charsets.UTF_8.newEncoder()
      .onMalformedInput(CodingErrorAction.REPORT)
      .onUnmappableCharacter(CodingErrorAction.REPORT)
      .encode(CharBuffer.wrap(text))
    ByteArray(buffer.remaining()).also { buffer.get(it) }
  } catch (_: CharacterCodingException) {
    null
  }

  private fun encodeInt(op: Byte, value: Int, tail: ByteArray = byteArrayOf()): ByteArray {
    require(value > 0)
    return ByteBuffer.allocate(INT_FRAME_BYTES + tail.size).put(op).putInt(value).put(tail).array()
  }

  private fun decodeInt(bytes: ByteArray): Int {
    validate(bytes.size == INT_FRAME_BYTES)
    return ByteBuffer.wrap(bytes).getInt(1).also { validate(it > 0) }
  }

  private fun decodeOpen(bytes: ByteArray): PipeFrame.Open {
    validate(bytes.size in (INT_FRAME_BYTES + 1)..(INT_FRAME_BYTES + MAX_NAME_BYTES))
    val window = ByteBuffer.wrap(bytes).getInt(1)
    val name = try {
      bytes.decodeToString(startIndex = INT_FRAME_BYTES, throwOnInvalidSequence = true)
    } catch (_: CharacterCodingException) {
      throw malformed()
    }
    validate(name.isNotBlank() && window > 0)
    return PipeFrame.Open(name, window)
  }

  private fun decodeReset(bytes: ByteArray): PipeFrame.Reset {
    validate(bytes.size == RESET_BYTES)
    val wireCode = ByteBuffer.wrap(bytes).getShort(1).toInt() and 0xffff
    val code = TransportErrorCode.fromWireCode(wireCode)
    validate(code.wireCode == wireCode)
    return PipeFrame.Reset(code)
  }

  private fun validate(condition: Boolean) {
    if (!condition) throw malformed()
  }

  private fun malformed() =
    RecordCodec.RecordException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Malformed pipe frame")
}
