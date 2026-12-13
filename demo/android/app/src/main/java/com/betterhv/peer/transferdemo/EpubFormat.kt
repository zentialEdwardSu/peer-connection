package com.betterhv.peer.transferdemo

import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.text.Normalizer
import java.util.zip.CRC32

/** Validates ZIP metadata without opening or extracting any EPUB entry. */
internal object EpubFormat {
    private const val LOCAL = 0x04034b50L
    private const val CENTRAL = 0x02014b50L
    private const val END = 0x06054b50L
    private val mime = "application/epub+zip".toByteArray(Charsets.US_ASCII)
    private val unsupportedExtra = setOf(0x0001, 0x7075, 0x9901, 0x756e)

    private data class Entry(
        val name: String, val rawName: ByteArray, val needed: Int, val time: Long, val flags: Int, val method: Int,
        val crc: Long, val compressed: Long, val expanded: Long, val offset: Long,
    )

    fun verify(file: RandomAccessFile) {
        val tailSize = minOf(file.length(), 65557).toInt()
        val tailOffset = file.length() - tailSize
        val tail = file.readAt(tailOffset, tailSize)
        val end = (tailSize - 22 downTo 0).firstOrNull { index ->
            tail.le32(index) == END && index + 22 + tail.le16(index + 20) == tailSize
        } ?: unsupported()
        accept(tail.le16(end + 4) == 0 && tail.le16(end + 6) == 0)
        val count = tail.le16(end + 10)
        val centralSize = tail.le32(end + 12)
        val centralOffset = tail.le32(end + 16)
        accept(count in 1..4096 && tail.le16(end + 8) == count && centralSize in 1L..4_194_304L &&
            centralOffset > 0 && centralOffset + centralSize == tailOffset + end)
        val entries = centralEntries(file.readAt(centralOffset, centralSize.toInt()), count)
        val ordered = entries.sortedBy(Entry::offset)
        accept(ordered.first().let { it.name == "mimetype" && it.offset == 0L && it.method == 0 && it.expanded == mime.size.toLong() })
        accept(entries.any { it.name == "META-INF/container.xml" && it.expanded > 0 } &&
            entries.any { it.name.endsWith(".opf") && it.expanded > 0 })
        var next = 0L
        for ((index, entry) in ordered.withIndex()) {
            accept(entry.offset == next)
            next = checkLocal(file, entry, centralOffset, index == 0)
        }
        accept(next == centralOffset)
    }

    private fun centralEntries(bytes: ByteArray, count: Int): List<Entry> {
        var cursor = 0
        var expansion = 0L
        val names = HashSet<String>()
        val entries = ArrayList<Entry>(count)
        repeat(count) {
            accept(bytes.size - cursor >= 46 && bytes.le32(cursor) == CENTRAL)
            val nameLength = bytes.le16(cursor + 28)
            val extraLength = bytes.le16(cursor + 30)
            val commentLength = bytes.le16(cursor + 32)
            val next = cursor + 46 + nameLength + extraLength + commentLength
            accept(next <= bytes.size && nameLength in 1..4096 && bytes.le16(cursor + 34) == 0)
            val rawName = bytes.copyOfRange(cursor + 46, cursor + 46 + nameLength)
            val name = zipName(rawName)
            accept(names.add(Normalizer.normalize(name, Normalizer.Form.NFC)))
            checkExtra(bytes, cursor + 46 + nameLength, extraLength)
            val flags = bytes.le16(cursor + 8)
            val method = bytes.le16(cursor + 10)
            checkMethod(flags, method)
            val attributes = bytes.le32(cursor + 38)
            val unixType = (attributes shr 16).toInt() and 0xf000
            val directory = name.endsWith('/')
            accept(attributes and 0x400 == 0L && (unixType == 0 || unixType == if (directory) 0x4000 else 0x8000))
            val compressed = bytes.le32(cursor + 20)
            val expanded = bytes.le32(cursor + 24)
            val offset = bytes.le32(cursor + 42)
            accept(compressed != 0xffff_ffffL && expanded != 0xffff_ffffL && offset != 0xffff_ffffL)
            accept((method != 0 || compressed == expanded) && (!directory || expanded == 0L) &&
                (expanded == 0L || compressed > 0L))
            expansion += expanded
            accept(expansion <= 512L * 1024 * 1024)
            entries.add(Entry(name, rawName, bytes.le16(cursor + 6), bytes.le32(cursor + 12), flags, method,
                bytes.le32(cursor + 16), compressed, expanded, offset))
            cursor = next
        }
        accept(cursor == bytes.size)
        return entries
    }

    private fun checkLocal(file: RandomAccessFile, entry: Entry, centralOffset: Long, first: Boolean): Long {
        accept(centralOffset - entry.offset >= 30)
        val head = file.readAt(entry.offset, 30)
        accept(head.le32(0) == LOCAL && head.le16(4) == entry.needed && head.le32(10) == entry.time &&
            head.le16(6) == entry.flags && head.le16(8) == entry.method &&
            head.le32(14) == entry.crc && head.le32(18) == entry.compressed && head.le32(22) == entry.expanded)
        val nameLength = head.le16(26)
        val extraLength = head.le16(28)
        accept(entry.rawName.size == nameLength)
        val dataOffset = entry.offset + 30 + nameLength + extraLength
        val next = dataOffset + entry.compressed
        accept(next <= centralOffset)
        val fields = file.readAt(entry.offset + 30, nameLength + extraLength)
        accept(fields.copyOfRange(0, nameLength).contentEquals(entry.rawName))
        checkExtra(fields, nameLength, extraLength)
        if (first) {
            accept(extraLength == 0 && entry.compressed == mime.size.toLong() &&
                file.readAt(dataOffset, mime.size).contentEquals(mime) && CRC32().also { it.update(mime) }.value == entry.crc)
        }
        return next
    }

    private fun checkMethod(flags: Int, method: Int) {
        val allowed = 0x800 or if (method == 8) 6 else 0
        accept(method in setOf(0, 8) && flags and allowed.inv() == 0)
    }

    private fun checkExtra(bytes: ByteArray, offset: Int, length: Int) {
        val end = offset + length
        var cursor = offset
        while (cursor < end) {
            accept(end - cursor >= 4 && bytes.le16(cursor) !in unsupportedExtra)
            cursor += 4 + bytes.le16(cursor + 2)
            accept(cursor <= end)
        }
    }

    private fun zipName(bytes: ByteArray): String {
        val name = try {
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: Exception) {
            unsupported()
        }
        val normalized = Normalizer.normalize(name, Normalizer.Form.NFKC)
        accept(pathIsSafe(name) && pathIsSafe(normalized) && name.count { it == '/' } == normalized.count { it == '/' })
        return name
    }

    private fun pathIsSafe(name: String): Boolean = name.isNotEmpty() &&
        name.none { it in "\\:\u2215\u2044" } && !name.codePoints().anyMatch(BookFormat::invisibleNameCodePoint) &&
        name.removeSuffix("/").split('/').none { it.isEmpty() || it == "." || it == ".." }
}
