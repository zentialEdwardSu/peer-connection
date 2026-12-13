package com.betterhv.peer.transferdemo

import com.betterhv.peer.android.AndroidPipe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest

internal data class SendOutcome(val book: BookOutcome?, val reverseFinished: Boolean)

internal object SessionFiles {
    suspend fun send(
        pipe: AndroidPipe,
        staged: StagedBook,
        onBytes: (Long) -> Unit,
        status: suspend () -> BookOutcome?,
    ): SendOutcome = withContext(Dispatchers.IO) {
        val offer = staged.offer
        val digest = MessageDigest.getInstance("SHA-256")
        val bytes = ByteArray(STREAM_BYTES)
        var cursor = 0L
        FileInputStream(staged.file).use { source ->
            while (true) {
                currentCoroutineContext().ensureActive()
                val count = source.read(bytes, 0, minOf(bytes.size.toLong(), offer.size - cursor + 1).toInt())
                if (count < 0) break
                if (count == 0) continue
                cursor += count
                if (cursor > offer.size) throw DemoFailure(DemoError.LENGTH)
                digest.update(bytes, 0, count)
                pipe.write(bytes, 0, count, 30_000)
                onBytes(cursor)
            }
        }
        if (cursor != offer.size) throw DemoFailure(DemoError.LENGTH)
        if (digest.digest().toHex() != offer.sha256) throw DemoFailure(DemoError.HASH)
        pipe.finish(30_000)

        supervisorScope {
            val reverse = async {
                try {
                    pipe.readInto(bytes, timeoutMillis = 30_000) == 0
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    false
                }
            }
            val terminal = awaitTerminal(status)
            SendOutcome(terminal, reverse.await())
        }
    }

    suspend fun receive(pipe: AndroidPipe, pending: PendingBook, onBytes: (Long) -> Unit) = withContext(Dispatchers.IO) {
        val digest = MessageDigest.getInstance("SHA-256")
        val bytes = ByteArray(STREAM_BYTES)
        val prefix = ByteArray(68)
        val prefixLength = when (pending.offer.kind) {
            BookKind.PDF -> 9
            BookKind.EPUB -> 4
            BookKind.MOBI, BookKind.AZW3 -> 68
        }
        var recorded = 0L
        FileOutputStream(pending.file).use { output ->
            while (true) {
                val count = pipe.readInto(bytes, timeoutMillis = 30_000)
                if (count == 0) break
                if (recorded + count > pending.offer.size) throw DemoFailure(DemoError.LENGTH)
                if (recorded < prefixLength) {
                    val part = minOf(count, prefixLength - recorded.toInt())
                    bytes.copyInto(prefix, recorded.toInt(), 0, part)
                    if (recorded + part == prefixLength.toLong()) {
                        BookFormat.verifyPrefix(pending.offer.kind, prefix.copyOf(prefixLength))
                    }
                }
                digest.update(bytes, 0, count)
                output.write(bytes, 0, count)
                recorded += count
                onBytes(recorded)
            }
            if (recorded != pending.offer.size) throw DemoFailure(DemoError.LENGTH)
            if (recorded < prefixLength) unsupported()
            if (digest.digest().toHex() != pending.offer.sha256) throw DemoFailure(DemoError.HASH)
            output.fd.sync()
        }
    }

    suspend fun awaitTerminal(status: suspend () -> BookOutcome?): BookOutcome? = withTimeoutOrNull(30_000) {
        while (true) {
            val result = try {
                status()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                null
            }
            when (result?.state) {
                BookState.SAVED, BookState.CANCELLED, BookState.FAILED -> return@withTimeoutOrNull result
                else -> delay(1_000)
            }
        }
        @Suppress("UNREACHABLE_CODE")
        null
    }
}
