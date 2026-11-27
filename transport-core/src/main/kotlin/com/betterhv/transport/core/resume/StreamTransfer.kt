package com.betterhv.transport.core.resume

import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.TransportErrorCode
import com.betterhv.transport.core.session.Exchange
import com.betterhv.transport.core.session.ExchangeException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.security.MessageDigest

/** Bytes the sender can stream, opened at any offset. */
class PayloadSource(
  val length: Long,
  val sha256: ByteArray,
  private val opener: (Long) -> InputStream,
) {
  fun open(offset: Long): InputStream = opener(offset)

  companion object {
    fun of(bytes: ByteArray): PayloadSource = PayloadSource(bytes.size.toLong(), TransportCrypto.sha256(bytes)) {
      bytes.inputStream().apply { skip(it) }
    }

    fun of(file: java.io.File, sha256: ByteArray): PayloadSource = PayloadSource(file.length(), sha256) { offset ->
      file.inputStream().apply { if (offset > 0) skip(offset) }
    }
  }
}

/** Destination of a received stream; [complete] returns false when the bytes do not verify. */
interface ByteSink {
  fun write(bytes: ByteArray)
  fun complete(sha256: ByteArray, totalBytes: Long): Boolean
  fun abort()
}

/** Writes to [file], hashing on the fly; a mismatch deletes the file. */
class FileByteSink(private val file: java.io.File) : ByteSink {
  private val output = java.io.BufferedOutputStream(java.io.FileOutputStream(file), 64 * 1024)
  private val digest = MessageDigest.getInstance("SHA-256")
  private var written = 0L

  override fun write(bytes: ByteArray) {
    output.write(bytes)
    digest.update(bytes)
    written += bytes.size
  }

  override fun complete(sha256: ByteArray, totalBytes: Long): Boolean {
    output.close()
    val ok = written == totalBytes && MessageDigest.isEqual(digest.digest(), sha256)
    if (!ok) file.delete()
    return ok
  }

  override fun abort() {
    runCatching { output.close() }
    file.delete()
  }
}

/** Collects a bounded stream in memory. */
class MemoryByteSink(private val limit: Int) : ByteSink {
  private val output = java.io.ByteArrayOutputStream()
  var bytes: ByteArray = ByteArray(0)
    private set

  override fun write(bytes: ByteArray) {
    check(output.size() + bytes.size <= limit) { "Payload exceeds $limit bytes" }
    output.write(bytes)
  }

  override fun complete(sha256: ByteArray, totalBytes: Long): Boolean {
    val value = output.toByteArray()
    bytes = value
    return value.size.toLong() == totalBytes && MessageDigest.isEqual(TransportCrypto.sha256(value), sha256)
  }

  override fun abort() = output.reset()
}

data class StreamChunk(val offset: Long, val bytes: ByteArray)

/** The application sends its own opening frame when its command requires one. */
interface StreamFrameAdapter<F : Any> {
  fun dataFrame(offset: Long, bytes: ByteArray): F
  fun completeFrame(totalBytes: Long, sha256: ByteArray): F
  fun extractData(frame: F): StreamChunk?
  fun isComplete(frame: F): Boolean
}

suspend fun <F : Any> Exchange<F>.sendStream(
  source: PayloadSource,
  adapter: StreamFrameAdapter<F>,
  offset: Long = 0,
  onProgress: (Long, Long) -> Unit = { _, _ -> },
) = withContext(Dispatchers.IO) {
  require(offset in 0..source.length)
  var position = offset
  val buffer = ByteArray(maxChunkBytes)
  source.open(position).use { input ->
    while (position < source.length) {
      val size = minOf(buffer.size.toLong(), source.length - position).toInt()
      val count = input.read(buffer, 0, size)
      if (count <= 0) throw ExchangeException(TransportErrorCode.ERROR_INTERNAL, "Stream ended at $position")
      send(adapter.dataFrame(position, buffer.copyOf(count)))
      position += count
      onProgress(position, source.length)
    }
  }
  send(adapter.completeFrame(source.length, source.sha256))
}

/** At a nonzero offset the sink must already contain the verified prefix. */
suspend fun <F : Any> Exchange<F>.receiveStream(
  sink: ByteSink,
  adapter: StreamFrameAdapter<F>,
  totalBytes: Long,
  sha256: ByteArray,
  offset: Long = 0,
  timeoutMillis: Long = 30_000,
  onProgress: (Long, Long) -> Unit = { _, _ -> },
): Long {
  require(offset in 0..totalBytes)
  var position = offset
  try {
    while (true) {
      val frame = receive(timeoutMillis)
      if (adapter.isComplete(frame)) {
        if (position != totalBytes || !sink.complete(sha256, totalBytes)) {
          throw ExchangeException(TransportErrorCode.ERROR_INTEGRITY_FAILED, "Stream did not verify")
        }
        return position
      }
      val chunk = adapter.extractData(frame)
        ?: throw ExchangeException(TransportErrorCode.ERROR_PROTOCOL_MISMATCH, "Expected stream data or completion")
      if (chunk.offset != position || chunk.bytes.isEmpty()) {
        throw ExchangeException(TransportErrorCode.ERROR_STREAM_RESET, "Stream gap at $position")
      }
      if (chunk.bytes.size > totalBytes - position) {
        throw ExchangeException(TransportErrorCode.ERROR_INTEGRITY_FAILED, "Stream exceeds expected size")
      }
      sink.write(chunk.bytes)
      position += chunk.bytes.size
      onProgress(position, totalBytes)
    }
  } catch (error: Throwable) {
    runCatching { sink.abort() }
    throw error
  }
}
