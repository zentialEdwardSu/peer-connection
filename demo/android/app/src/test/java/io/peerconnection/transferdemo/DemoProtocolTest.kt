package io.peerconnection.transferdemo

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile

class DemoProtocolTest {
    @Test fun automaticHelloBindsBothPlatforms() {
        for (platform in listOf("android", "windows", "kindle")) {
            val hello = DemoMessage.Hello(platform, "auto")
            assertEquals(true, validAutoHello(hello))
            assertEquals(hello, DemoProtocol.decode(DemoProtocol.encode(hello)))
            assertEquals(platform, matchingAutoPlatform(DemoReply(platform = platform, network = "auto"), platform))
        }
        assertEquals(false, validAutoHello(DemoMessage.Hello("android", "lan", "1234abcd")))
        assertEquals(false, validAutoHello(DemoMessage.Hello("android", "auto", "1234abcd")))
        assertNull(matchingAutoPlatform(DemoReply(platform = "windows", network = "auto"), "kindle"))
        assertNull(matchingAutoPlatform(DemoReply(platform = "android", network = "lan"), "android"))
        assertEquals(DemoMessage.Idle, DemoProtocol.decode(DemoProtocol.encode(DemoMessage.Idle)))
    }

    private val protocol = File(checkNotNull(System.getProperty("peer.demo.protocol")))

    @Test fun sharedJsonRequestsAndNotifications() {
        val vectors = JsonParser.parseString(File(protocol, "messages.json").readText()).asJsonArray
        for ((index, raw) in vectors.withIndex()) {
            val vector = raw.asJsonObject
            val text = vector.get("json").asString
            val decoded = runCatching { DemoProtocol.decode(text.toByteArray(Charsets.UTF_8)) }
            assertEquals("Vector ${index + 1}: $text", vector.get("valid").asBoolean, decoded.isSuccess)
            decoded.getOrNull()?.let { assertEquals(it, DemoProtocol.decode(DemoProtocol.encode(it))) }
        }
    }

    @Test fun fileCapabilities() {
        val file = File.createTempFile("mercury-file", ".part")
        try {
            assertEquals(BookKind.FILE, BookFormat.verify(file, "video.mp4").kind)
            assertEquals(BookKind.FILE, BookFormat.verify(file, "notes").kind)
            assertEquals(BookKind.FILE, BookFormat.verify(file, "book.epub").kind)
            file.writeText("hello")
            assertEquals(BookKind.TXT, BookFormat.verify(file, "notes.txt", true).kind)
            assertThrows(DemoFailure::class.java) { BookFormat.verify(file, "book.epub", true) }
            assertThrows(DemoFailure::class.java) { BookFormat.verify(file, "fake.pdf", true) }
            assertThrows(DemoFailure::class.java) { BookFormat.name("../notes") }
        } finally {
            file.delete()
        }
    }

    @Test fun utf8AndPipeNameAreStrict() {
        val id = "00112233445566778899aabbccddeeff"
        assertEquals(id, DemoProtocol.pipeId(DemoProtocol.pipeName(id)))
        assertEquals("mercury.file.v2/" + id, DemoProtocol.pipeName(id))
        assertNull(DemoProtocol.pipeId(DemoProtocol.pipeName(id) + "/suffix"))
        assertThrows(DemoFailure::class.java) { DemoProtocol.decode(byteArrayOf(0xc3.toByte(), 0x28)) }
        assertThrows(DemoFailure::class.java) {
            DemoProtocol.decode("""{"v":1,"op":"text.send","id":"$id","body":"\uD800"}""".toByteArray())
        }
        assertThrows(DemoFailure::class.java) {
            DemoProtocol.decode("""{"v":2,"op":"text.send","id":"$id","body":"hello"}""".toByteArray())
        }
    }

    @Test fun statusRepliesBindTheirIdAndTerminalEvidence() {
        val id = "00112233445566778899aabbccddeeff"
        val digest = "a".repeat(64)
        val status = DemoMessage.Status(id)
        val saved = DemoReply(id, outcome = BookOutcome(BookState.SAVED, 17, digest))
        assertEquals(saved, DemoProtocol.decodeReply(DemoProtocol.encodeReply(saved), status))
        val failed = DemoReply(id, outcome = BookOutcome.failed(DemoError.HASH))
        assertEquals(failed, DemoProtocol.decodeReply(DemoProtocol.encodeReply(failed), status))
        assertThrows(DemoFailure::class.java) {
            DemoProtocol.decodeReply(DemoProtocol.encodeReply(saved.copy(id = "b".repeat(32))), status)
        }
        assertThrows(DemoFailure::class.java) {
            DemoProtocol.decodeReply("""{"v":2,"ok":true,"id":"$id","state":"saved","size":17}""".toByteArray(), status)
        }
    }

    @Test fun oversizedBooksAreRejectedBeforeParsing() {
        val file = File.createTempFile("demo-size", ".part")
        try {
            RandomAccessFile(file, "rw").use { it.setLength(MAX_BOOK_BYTES + 1) }
            assertEquals(DemoError.TOO_LARGE, assertThrows(DemoFailure::class.java) { BookFormat.verify(file, "book.pdf", true) }.reason)
        } finally {
            file.delete()
        }
    }

    @Test fun rejectedOfferIsNotAReplayableReceipt() {
        val ledger = RecentTransactions { 0L }
        val id = "a".repeat(32)
        val offer = DemoMessage.Offer(BookOffer(id, "test.pdf", BookKind.PDF, 100, "1".repeat(64)))
        val rejected = BookOutcome.failed(DemoError.REJECTED)
        ledger.remember(offer, rejected)
        assertEquals(DemoError.CONFLICT, ledger.replay(offer)?.error)
        assertEquals(rejected, ledger[id]?.file)
    }

    @Test fun duplicateReceiptsAreBoundedAndExpire() {
        var now = 0L
        val ledger = RecentTransactions { now }
        val first = DemoMessage.Offer(BookOffer("0".repeat(32), "file.bin", BookKind.FILE, 0, "1".repeat(64)))
        ledger.remember(first)
        assertEquals(0L, ledger[first.id]?.time)
        for (number in 1..128) {
            ledger.remember(DemoMessage.Offer(first.book.copy(id = number.toString(16).padStart(32, '0'))))
        }
        assertNull(ledger[first.id])
        val recent = "80".padStart(32, '0')
        assertEquals(0L, ledger[recent]?.time)
        now = 600_000
        assertNull(ledger[recent])
    }
}
