package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.codec.RecordCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class PipeCodecTest {
  @Test
  fun encodesAndDecodesAllOpcodes() {
    val cases = listOf(
      PipeFrame.Open("é", 256) to (byteArrayOf(1, 0, 0, 1, 0) + "é".encodeToByteArray()),
      PipeFrame.Accept(512) to byteArrayOf(2, 0, 0, 2, 0),
      PipeFrame.Data(byteArrayOf(9, 8)) to byteArrayOf(3, 9, 8),
      PipeFrame.Window(1) to byteArrayOf(4, 0, 0, 0, 1),
      PipeFrame.Fin to byteArrayOf(5),
      PipeFrame.Reset(TransportErrorCode.ERROR_STREAM_RESET) to byteArrayOf(6, 0, 19),
    )
    for ((frame, bytes) in cases) {
      assertArrayEquals(bytes, PipeCodec.encode(frame))
      assertEquals(frame, PipeCodec.decode(bytes))
    }
  }

  @Test
  fun rejectsMalformedFrames() {
    val cases = listOf(
      byteArrayOf(),
      byteArrayOf(1, 0, 0, 0, 1),
      byteArrayOf(1, 0, 0, 0, 1, 32),
      byteArrayOf(1, 0, 0, 0, 1, -1),
      byteArrayOf(1, 0, 0, 0, 1) + ByteArray(PipeCodec.MAX_NAME_BYTES + 1) { 65 },
      byteArrayOf(1, 0, 0, 0, 0, 65),
      byteArrayOf(2, 0, 0, 0, 0),
      byteArrayOf(2, 0, 0, 1),
      byteArrayOf(2, 0, 0, 0, 1, 0),
      byteArrayOf(3),
      byteArrayOf(4, -1, -1, -1, -1),
      byteArrayOf(4),
      byteArrayOf(5, 0),
      byteArrayOf(6, 0),
      byteArrayOf(6, 0, 127),
      byteArrayOf(7),
    )
    for (bytes in cases) {
      val error = assertThrows(RecordCodec.RecordException::class.java) { PipeCodec.decode(bytes) }
      assertEquals(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, error.code)
    }
  }

  @Test
  fun rejectsUnpairedUtf16SurrogateNamesLocally() {
    val malformed = "\uD800"
    assertFalse(PipeCodec.validName(malformed))
    assertThrows(IllegalArgumentException::class.java) {
      PipeCodec.encode(PipeFrame.Open(malformed, 256))
    }
  }
}
