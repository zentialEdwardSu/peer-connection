package io.peerconnection.transferdemo

import java.io.File
import java.io.RandomAccessFile
import java.text.Normalizer

internal data class BookName(val value: String, val kind: BookKind)

internal object BookFormat {
    private val dangerousTokens = setOf("sh", "exe", "bat", "cmd", "ps1", "apk", "bin", "txt", "kfx", "zip", "js",
        "vbs", "com", "scr", "msi", "lnk", "jar", "html", "htm", "kpkg", "pdf", "epub", "mobi", "azw3")
    private val devices = Regex("(?i)^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]|CONIN\\$|CONOUT\\$)$")
    private val pdfVersion = Regex("%PDF-(1\\.[0-7]|2\\.0)")
    private val eofLine = Regex("(^|[\\r\\n])%%EOF$")
    private val startXref = Regex("(^|[\\r\\n])startxref[ \\t]*[\\r\\n]+[ \\t]*([0-9]+)[ \\t\\r\\n]*$")

    fun name(input: String, kindle: Boolean = false): BookName {
        val value = Normalizer.normalize(input, Normalizer.Form.NFC)
        val compatibility = Normalizer.normalize(value, Normalizer.Form.NFKC)
        if (!safeName(input) || !safeName(value) || !safeName(compatibility)) throw DemoFailure(DemoError.UNSAFE_NAME)
        if (!kindle) return BookName(value, BookKind.FILE)
        val kind = BookKind.fromWire(value.substringAfterLast('.', "").asciiLowercase())
        if (kind == null || kind == BookKind.FILE || kind == BookKind.EPUB || compatibility.split('.').drop(1).dropLast(1).any { it.trim(' ').asciiLowercase() in dangerousTokens }) unsupported()
        return BookName(value, kind)
    }

    fun check(offer: BookOffer, kindle: Boolean) {
        if (name(offer.name, kindle).kind != offer.kind) unsupported()
        if (kindle && offer.size == 0L) unsupported()
        if (kindle && offer.size > MAX_BOOK_BYTES) throw DemoFailure(DemoError.TOO_LARGE)
    }

    fun verify(file: File, displayName: String, kindle: Boolean = false): BookName {
        val book = name(displayName, kindle)
        if (kindle && file.length() == 0L) unsupported()
        if (kindle && file.length() > MAX_BOOK_BYTES) throw DemoFailure(DemoError.TOO_LARGE)
        if (kindle) RandomAccessFile(file, "r").use { input ->
            when (book.kind) {
                BookKind.PDF -> pdf(input)
                BookKind.MOBI -> palm(input, 6L)
                BookKind.AZW3 -> palm(input, 8L)
                BookKind.PRC, BookKind.AZW -> accept(input.length() >= 68L && input.readAt(60, 8).ascii(0, 8) == "BOOKMOBI")
                BookKind.TPZ -> accept(input.length() >= 4L && input.readAt(0, 4).ascii(0, 4) == "TPZ0")
                BookKind.KFX -> accept(input.length() >= 4L && input.readAt(0, 4).ascii(0, 4) == "CONT")
                BookKind.TXT -> {
                    val prefix = input.readAt(0, minOf(input.length(), 4096L).toInt())
                    val utf16 = prefix.size >= 2 && (prefix[0] == 0xff.toByte() && prefix[1] == 0xfe.toByte() ||
                        prefix[0] == 0xfe.toByte() && prefix[1] == 0xff.toByte())
                    if (!utf16) accept(prefix.none { it == 0.toByte() || it in 1..8 || it in 14..31 })
                }
                else -> Unit
            }
        }
        return book
    }

    fun verifyPrefix(kind: BookKind, prefix: ByteArray) {
        when (kind) {
            BookKind.PDF -> accept(prefix.size >= 9 && pdfVersion.matches(prefix.ascii(0, 8)) && prefix[8].toInt() in listOf(10, 13))
            BookKind.EPUB -> accept(prefix.size >= 4 && prefix.le32(0) == 0x04034b50L)
            BookKind.MOBI, BookKind.AZW3 -> accept(prefix.size >= 68 && prefix.ascii(60, 8) == "BOOKMOBI")
            else -> Unit
        }
    }

    private fun safeName(value: String): Boolean {
        val bytes = runCatching { DemoProtocol.utf8(value).size }.getOrDefault(0)
        return bytes in 1..180 && value.first() !in " ." && value.last() !in " ." &&
            value.none { it in "/\\:<>?*\"|\u2215\u2044" } && value.codePoints().noneMatch(::invisibleNameCodePoint) &&
            !devices.matches(value.substringBefore('.').trimEnd(' '))
    }

    internal fun invisibleNameCodePoint(cp: Int): Boolean = when (Character.getType(cp)) {
        Character.FORMAT.toInt(), Character.CONTROL.toInt(), Character.SURROGATE.toInt(),
        Character.LINE_SEPARATOR.toInt(), Character.PARAGRAPH_SEPARATOR.toInt() -> true
        Character.SPACE_SEPARATOR.toInt() -> cp != 32
        else -> false
    }


    private fun pdf(file: RandomAccessFile) {
        verifyPrefix(BookKind.PDF, file.readAt(0, 9))
        val size = file.length()
        val tail = minOf(size, 4096).toInt()
        val content = file.readAt(size - tail, tail).toString(Charsets.ISO_8859_1).trimEnd { it in " \t\n\r\u000B\u000C" }
        val eof = eofLine.find(content) ?: unsupported()
        val xref = startXref.find(content.substring(0, eof.range.first)) ?: unsupported()
        accept(xref.groupValues[2].toLongOrNull()?.let { it in 0 until size } == true)
    }

    private fun palm(file: RandomAccessFile, version: Long) {
        val size = file.length()
        val pdb = file.readAt(0, 78)
        verifyPrefix(BookKind.MOBI, pdb)
        val count = pdb.be16(76)
        accept(count >= 2 && pdb.be32(72) == 0L)
        val table = file.readAt(78, count * 8)
        val offsets = LongArray(count) { table.be32(it * 8) }
        var previous = 77L + table.size
        for (offset in offsets) {
            accept(offset > previous && offset < size)
            previous = offset
        }
        val first = offsets[0]
        val recordLength = offsets[1] - first
        accept(recordLength >= 132)
        val header = file.readAt(first, 132)
        accept(header.be16(0) in setOf(1, 2, 17480) && header.be16(12) == 0)
        val textLength = header.be32(4)
        val textRecords = header.be16(8)
        val textRecordSize = header.be16(10)
        accept(textLength > 0 && textRecords in 1 until count && textRecordSize > 0 &&
            textLength <= textRecords.toLong() * textRecordSize && header.ascii(16, 4) == "MOBI" && header.be32(36) == version)
        val mobiLength = header.be32(20)
        val headerEnd = 16 + mobiLength
        accept(mobiLength >= 116 && headerEnd <= recordLength)
        if (mobiLength >= 164) {
            val drm = file.readAt(first + 168, 12)
            accept(drm.be32(4) == 0L && drm.be32(8) == 0L)
        }
        if (header.be32(128) and 0x40 != 0L) verifyExth(file, first + headerEnd, first + recordLength)
        for (index in 1 until count) {
            val end = offsets.getOrNull(index + 1) ?: size
            if (end - offsets[index] == 8L) accept(file.readAt(offsets[index], 8).ascii(0, 8) != "BOUNDARY")
        }
    }

    private fun verifyExth(file: RandomAccessFile, offset: Long, boundary: Long) {
        accept(boundary - offset >= 12)
        val head = file.readAt(offset, 12)
        accept(head.ascii(0, 4) == "EXTH")
        val length = head.be32(4)
        val count = head.be32(8)
        accept(length >= 12 && length <= boundary - offset && count <= (length - 12) / 8 && count <= 4096)
        var cursor = offset + 12
        repeat(count.toInt()) {
            accept(cursor + 8 <= offset + length)
            val record = file.readAt(cursor, 8)
            val size = record.be32(4)
            accept(size >= 8 && cursor + size <= offset + length && record.be32(0) != 121L)
            cursor += size
        }
    }
}

internal fun RandomAccessFile.readAt(offset: Long, count: Int): ByteArray {
    accept(offset >= 0 && count >= 0 && offset <= length() && count.toLong() <= length() - offset)
    seek(offset)
    return ByteArray(count).also(::readFully)
}

internal fun String.asciiLowercase(): String = map { if (it in 'A'..'Z') it.lowercaseChar() else it }.joinToString("")
internal fun ByteArray.ascii(offset: Int, count: Int): String = String(this, offset, count, Charsets.ISO_8859_1)
internal fun ByteArray.le16(offset: Int): Int = (this[offset].toInt() and 255) or ((this[offset + 1].toInt() and 255) shl 8)
internal fun ByteArray.le32(offset: Int): Long = le16(offset).toLong() or (le16(offset + 2).toLong() shl 16)
internal fun ByteArray.be16(offset: Int): Int = ((this[offset].toInt() and 255) shl 8) or (this[offset + 1].toInt() and 255)
internal fun ByteArray.be32(offset: Int): Long = (be16(offset).toLong() shl 16) or be16(offset + 2).toLong()
internal fun accept(ok: Boolean) { if (!ok) unsupported() }
internal fun unsupported(): Nothing = throw DemoFailure(DemoError.UNSUPPORTED_FILE_TYPE)
