package com.betterhv.peer.android

import kotlinx.coroutines.channels.Channel
import java.util.concurrent.atomic.AtomicInteger

/** Bounded by both value count and cumulative storage, including in-flight offers. */
internal class BleValueInbox {
  private val values = Channel<ByteArray>(32)
  private val bytes = AtomicInteger()

  fun offer(value: ByteArray): Boolean {
    if (bytes.addAndGet(value.size) > MAX_BYTES) {
      bytes.addAndGet(-value.size)
      values.close(BleOverflowException())
      return false
    }
    val accepted = values.trySend(value.copyOf()).isSuccess
    if (!accepted) {
      bytes.addAndGet(-value.size)
      values.close(BleOverflowException())
    }
    return accepted
  }

  suspend fun receive(): ByteArray? {
    val result = values.receiveCatching()
    result.exceptionOrNull()?.let { throw it }
    return result.getOrNull()?.also { bytes.addAndGet(-it.size) }
  }

  fun close(failure: Throwable? = null) {
    values.close(failure)
  }

  private companion object {
    const val MAX_BYTES = 1_536
  }
}
