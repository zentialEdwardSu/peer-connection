package io.peerconnection.transferdemo

import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.OsConstants
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

internal data class StagedBook(val offer: BookOffer, val file: File)
internal data class ReceivedBook(val offer: BookOffer, val uri: Uri, val displayName: String)
internal data class PendingBook(val offer: BookOffer, val uri: Uri, val file: File)

internal class BookStorage(private val context: Context) {
    private val resolver = context.contentResolver
    private val scratch = File(context.noBackupFilesDir, "book-staging")
    private val pending = context.getSharedPreferences("own-pending-downloads", Context.MODE_PRIVATE)
    private val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
    private val relativePath = "${Environment.DIRECTORY_DOWNLOADS}/Mercury/"

    suspend fun recover() = withContext(Dispatchers.IO) {
        scratch.listFiles()?.forEach { file ->
            if (file.name.matches(Regex("(send|recv|export)-[0-9]+\\.part")) && file.isFile) file.delete()
        }
        val candidates = pending.all.keys.mapNotNull { raw ->
            Uri.parse(raw).takeIf { it.scheme == ContentResolver.SCHEME_CONTENT && it.authority == MediaStore.AUTHORITY }
        }.toMutableSet()
        runCatching {
            val projection = arrayOf(MediaStore.Downloads._ID)
            val filter = "${MediaStore.Downloads.RELATIVE_PATH}=? AND ${MediaStore.Downloads.OWNER_PACKAGE_NAME}=? AND ${MediaStore.Downloads.IS_PENDING}=1"
            val args = arrayOf(relativePath, context.packageName)
            val cursor = if (Build.VERSION.SDK_INT >= 30) {
                resolver.query(collection, projection, Bundle().apply {
                    putString(ContentResolver.QUERY_ARG_SQL_SELECTION, filter)
                    putStringArray(ContentResolver.QUERY_ARG_SQL_SELECTION_ARGS, args)
                    putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_INCLUDE)
                }, null)
            } else {
                @Suppress("DEPRECATION")
                resolver.query(MediaStore.setIncludePending(collection), projection, filter, args, null)
            }
            cursor?.use {
                while (it.moveToNext()) candidates += Uri.withAppendedPath(collection, it.getLong(0).toString())
            }
        }
        for (uri in candidates) discardRow(uri)
    }

    suspend fun stage(uri: Uri, kindle: Boolean): StagedBook = withContext(Dispatchers.IO) {
        val name = BookFormat.name(displayName(uri) ?: throw DemoFailure(DemoError.UNSAFE_NAME), kindle)
        ensureScratchSpace(8L * 1024 * 1024)
        val file = scratchFile("send")
        try {
            val result = openInput(uri).use { input -> FileOutputStream(file).use { output -> copy(input, output, if (kindle) MAX_BOOK_BYTES else Long.MAX_VALUE) } }
            if (kindle && result.bytes == 0L) unsupported()
            ensureScratchSpace(8L * 1024 * 1024)
            BookFormat.verify(file, name.value, kindle)
            StagedBook(BookOffer(DemoProtocol.newId(), name.value, name.kind, result.bytes, result.hash), file)
        } catch (failure: Throwable) {
            file.delete()
            throw failure
        }
    }

    suspend fun reserve(offer: BookOffer): PendingBook = withContext(Dispatchers.IO) {
        val kindle = offer.kind != BookKind.FILE
        BookFormat.check(offer, kindle)
        val name = BookFormat.name(offer.name, kindle)
        if (offer.size > (Long.MAX_VALUE - 8L * 1024 * 1024) / 2) throw DemoFailure(DemoError.NO_SPACE)
        ensureScratchSpace(2 * offer.size + 8L * 1024 * 1024)
        val downloadSpace = stat(context.getExternalFilesDir(null))
        if (downloadSpace != null && downloadSpace < offer.size + 8L * 1024 * 1024) throw DemoFailure(DemoError.NO_SPACE)
        val file = scratchFile("recv")
        var uri: Uri? = null
        try {
            uri = resolver.insert(collection, ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name.value)
                put(MediaStore.Downloads.MIME_TYPE, offer.kind.mime)
                put(MediaStore.Downloads.RELATIVE_PATH, relativePath)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }) ?: throw DemoFailure(DemoError.IO)
            if (!pending.edit().putBoolean(uri.toString(), true).commit()) throw DemoFailure(DemoError.IO)
            checkedPendingName(uri, offer.kind)
            PendingBook(offer, uri, file)
        } catch (failure: Throwable) {
            uri?.let(::discardRow)
            file.delete()
            throw failure
        }
    }

    /** Copies the verified private file to a pending row and reopens the row to verify the copy. */
    suspend fun preparePublication(book: PendingBook) = withContext(Dispatchers.IO) {
        val offer = book.offer
        BookFormat.verify(book.file, offer.name, offer.kind != BookKind.FILE)
        checkedPendingName(book.uri, offer.kind)
        val descriptor = resolver.openFileDescriptor(book.uri, "wt") ?: throw DemoFailure(DemoError.IO)
        ParcelFileDescriptor.AutoCloseOutputStream(descriptor).use { output ->
            val actual = FileInputStream(book.file).use { source -> copy(source, output, offer.size) }
            verify(actual, offer)
            output.flush()
            output.fd.sync()
        }
        verify(openInput(book.uri).use { copy(it, null, offer.size) }, offer)
        checkedPendingName(book.uri, offer.kind)
    }

    /** Called while the session owns the publication lock. A committed row is never removed by cleanup. */
    suspend fun commit(book: PendingBook): ReceivedBook = withContext(Dispatchers.IO) {
        val actual = checkedPendingName(book.uri, book.offer.kind)
        val change = resolver.update(book.uri, ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }, null, null)
        if (change != 1) throw DemoFailure(DemoError.IO)
        pending.edit().remove(book.uri.toString()).apply()
        book.file.delete()
        ReceivedBook(book.offer, book.uri, actual)
    }

    suspend fun discard(book: PendingBook) = withContext(Dispatchers.IO) {
        book.file.delete()
        discardRow(book.uri)
    }

    suspend fun export(book: ReceivedBook, destination: Uri) = withContext(Dispatchers.IO) {
        val name = BookFormat.name(displayName(destination) ?: throw DemoFailure(DemoError.UNSAFE_NAME), book.offer.kind != BookKind.FILE)
        if (name.kind != book.offer.kind) unsupported()
        ensureScratchSpace(book.offer.size + 8L * 1024 * 1024)
        val snapshot = scratchFile("export")
        try {
            val actual = openInput(book.uri).use { input ->
                FileOutputStream(snapshot).use { output -> copy(input, output, book.offer.size) }
            }
            verify(actual, book.offer)
            BookFormat.verify(snapshot, name.value, book.offer.kind != BookKind.FILE)
            if (BookFormat.name(displayName(destination) ?: throw DemoFailure(DemoError.UNSAFE_NAME), book.offer.kind != BookKind.FILE).kind != book.offer.kind) unsupported()
            val output = resolver.openOutputStream(destination, "wt") ?: throw DemoFailure(DemoError.IO)
            output.use { FileInputStream(snapshot).use { input -> verify(copy(input, it, book.offer.size), book.offer) } }
            verify(openInput(destination).use { copy(it, null, book.offer.size) }, book.offer)
        } finally {
            snapshot.delete()
        }
    }

    private data class Row(val name: String, val path: String, val owner: String?, val isPending: Boolean)

    private fun ownRow(uri: Uri): Row? {
        val fields = arrayOf(MediaStore.Downloads.DISPLAY_NAME, MediaStore.Downloads.RELATIVE_PATH,
            MediaStore.Downloads.OWNER_PACKAGE_NAME, MediaStore.Downloads.IS_PENDING)
        return resolver.query(uri, fields, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) Row(cursor.getString(0), cursor.getString(1), cursor.getString(2), cursor.getInt(3) == 1) else null
        }?.takeIf { it.owner == context.packageName && it.path == relativePath }
    }

    private fun checkedPendingName(uri: Uri, kind: BookKind): String {
        val row = ownRow(uri)?.takeIf { it.isPending } ?: throw DemoFailure(DemoError.IO)
        if (BookFormat.name(row.name, kind != BookKind.FILE).kind != kind) unsupported()
        return row.name
    }

    private fun discardRow(uri: Uri) {
        val finished = runCatching {
            val row = ownRow(uri)
            row == null || !row.isPending || resolver.delete(uri, null, null) == 1
        }.getOrDefault(false)
        if (finished) pending.edit().remove(uri.toString()).apply()
    }

    private fun displayName(uri: Uri): String? = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
        ?.use { if (it.moveToFirst()) it.getString(0) else null }

    private fun openInput(uri: Uri): InputStream = resolver.openInputStream(uri) ?: throw DemoFailure(DemoError.IO)

    private fun scratchFile(operation: String): File {
        if (!scratch.isDirectory && !scratch.mkdirs() && !scratch.isDirectory) throw DemoFailure(DemoError.IO)
        return File.createTempFile("$operation-", ".part", scratch)
    }

    private fun ensureScratchSpace(bytes: Long) {
        val available = stat(context.noBackupFilesDir) ?: throw DemoFailure(DemoError.IO)
        if (available < bytes) throw DemoFailure(DemoError.NO_SPACE)
    }

    private fun stat(path: File?): Long? = path?.let { runCatching { StatFs(it.path).availableBytes }.getOrNull() }

    private data class Copy(val bytes: Long, val hash: String)

    private suspend fun copy(input: InputStream, output: OutputStream?, limit: Long): Copy {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(STREAM_BYTES)
        var length = 0L
        while (true) {
            currentCoroutineContext().ensureActive()
            val read = input.read(buffer, 0, if (length == limit) 1 else minOf(buffer.size.toLong(), limit - length).toInt())
            if (read < 0) break
            val count = if (read > 0) read else {
                val byte = input.read()
                if (byte < 0) break
                buffer[0] = byte.toByte()
                1
            }
            if (count.toLong() > limit - length) throw DemoFailure(if (limit == MAX_BOOK_BYTES) DemoError.TOO_LARGE else DemoError.LENGTH)
            length += count
            output?.write(buffer, 0, count)
            digest.update(buffer, 0, count)
        }
        return Copy(length, digest.digest().toHex())
    }

    private fun verify(result: Copy, offer: BookOffer) {
        if (result.bytes != offer.size) throw DemoFailure(DemoError.LENGTH)
        if (result.hash != offer.sha256) throw DemoFailure(DemoError.HASH)
    }
}

internal fun transferError(failure: Throwable): DemoError = when {
    failure is DemoFailure -> failure.reason
    generateSequence(failure) { it.cause }.any { it is ErrnoException && it.errno == OsConstants.ENOSPC } -> DemoError.NO_SPACE
    else -> DemoError.IO
}
