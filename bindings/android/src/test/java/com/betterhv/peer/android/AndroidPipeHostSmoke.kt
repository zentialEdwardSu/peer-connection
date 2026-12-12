package com.betterhv.peer.android

import java.io.IOException
import java.net.SocketTimeoutException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** Exercises the public suspending pipe API against the desktop JNI library. */
object AndroidPipeHostSmoke {
  private const val BLOCKED_WRITE_SIZE = 16 * 1024 * 1024
  private const val CHECK_TIMEOUT = 5_000L

  @JvmStatic
  fun verifyWriteDeadline(local: Long, remote: Long) {
    AndroidPipe(local).use { pipe ->
      runBlocking {
        val failure = runCatching { pipe.write(ByteArray(BLOCKED_WRITE_SIZE), timeoutMillis = 250) }
          .exceptionOrNull()
        check(failure is SocketTimeoutException) { "A stalled write should time out, got $failure" }
        checkClosed(pipe)
        checkReset(remote)
      }
    }
  }

  @JvmStatic
  fun verifyFinishDeadline(local: Long, remote: Long) {
    AndroidPipe(local).use { pipe ->
      runBlocking {
        val writer = async { runCatching { pipe.write(ByteArray(BLOCKED_WRITE_SIZE), 120_000) } }
        try {
          checkWriteStarted(remote)
          val failure = runCatching { pipe.finish(timeoutMillis = 250) }.exceptionOrNull()
          check(failure is SocketTimeoutException) { "A finish queued behind a writer should time out, got $failure" }
          check(withTimeout(CHECK_TIMEOUT) { writer.await() }.exceptionOrNull() is IOException)
          checkClosed(pipe)
          checkReset(remote)
        } finally {
          pipe.close()
        }
      }
    }
  }

  @JvmStatic
  fun verifyWriteCancellation(local: Long, remote: Long) {
    AndroidPipe(local).use { pipe ->
      runBlocking {
        val writer = launch { pipe.write(ByteArray(BLOCKED_WRITE_SIZE), 120_000) }
        try {
          checkWriteStarted(remote)
          check(writer.isActive) { "Write completed without draining the remote pipe" }
          withTimeout(CHECK_TIMEOUT) { writer.cancelAndJoin() }
          checkClosed(pipe)
          checkReset(remote)
        } finally {
          pipe.close()
        }
      }
    }
  }

  private suspend fun checkWriteStarted(remote: Long) {
    val prefix = withContext(Dispatchers.IO) { NativeBridge.readPipe(remote, CHECK_TIMEOUT) }
    check(prefix?.isNotEmpty() == true) { "Writer never sent data" }
  }

  private fun checkClosed(pipe: AndroidPipe) {
    val failure = runCatching { pipe.carrier }.exceptionOrNull()
    check(failure is IllegalStateException) { "The Android pipe handle should be closed, got $failure" }
  }

  private fun checkReset(remote: Long) {
    try {
      repeat(256) {
        check(NativeBridge.readPipe(remote, CHECK_TIMEOUT) != null) { "Remote pipe ended cleanly" }
      }
      error("Remote pipe never saw a reset")
    } catch (failure: IOException) {
      check(failure.message?.contains("rejected") == true) { "Remote pipe should see a reset, got $failure" }
    }
  }
}
