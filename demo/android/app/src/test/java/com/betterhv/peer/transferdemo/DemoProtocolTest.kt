package com.betterhv.peer.transferdemo

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile

class DemoProtocolTest {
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

    @Test fun sharedBookValidationVectors() {
        val root = File(protocol, "book-v1")
        val vectors = JsonParser.parseString(File(root, "vectors.json").readText()).asJsonArray
        for (raw in vectors) {
            val vector = raw.asJsonObject
            val file = File(root, vector.get("file").asString)
            val name = vector.get("name").asString
            val result = try {
                BookFormat.verify(file, name).kind.wire
            } catch (failure: DemoFailure) {
                failure.reason.wire
            }
            assertEquals("${file.name} as $name", vector.get("result").asString, result)
        }
    }

    @Test fun utf8AndPipeNameAreStrict() {
        val id = "00112233445566778899aabbccddeeff"
        assertEquals(id, DemoProtocol.pipeId(DemoProtocol.pipeName(id)))
        assertEquals(45, DemoProtocol.pipeName(id).length)
        assertNull(DemoProtocol.pipeId(DemoProtocol.pipeName(id) + "/suffix"))
        assertThrows(DemoFailure::class.java) { DemoProtocol.decode(byteArrayOf(0xc3.toByte(), 0x28)) }
        assertThrows(DemoFailure::class.java) {
            DemoProtocol.decode("""{"v":1,"op":"text.send","id":"$id","body":"\uD800"}""".toByteArray())
        }
        val body = "汉".repeat(2730) + "xx"
        val text = DemoMessage.Text(id, body)
        assertEquals(text, DemoProtocol.decode(DemoProtocol.encode(text)))
        assertThrows(DemoFailure::class.java) { DemoProtocol.encode(text.copy(body = body + "x")) }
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
            DemoProtocol.decodeReply("""{"v":1,"ok":true,"id":"$id","state":"saved","size":17}""".toByteArray(), status)
        }
    }

    @Test fun oversizedBooksAreRejectedBeforeParsing() {
        val file = File.createTempFile("demo-size", ".part")
        try {
            RandomAccessFile(file, "rw").use { it.setLength(MAX_BOOK_BYTES + 1) }
            assertEquals(DemoError.TOO_LARGE, assertThrows(DemoFailure::class.java) { BookFormat.verify(file, "book.pdf") }.reason)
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
        val text = DemoMessage.Text("b".repeat(32), "hello")
        ledger.remember(text)
        assertEquals(DemoReply(text.id), ledger.replay(text))
        assertEquals(DemoError.CONFLICT, ledger.replay(text.copy(body = "changed"))?.error)
    }

    @Test fun duplicateReceiptsAreBoundedAndExpire() {
        var now = 0L
        val ledger = RecentTransactions { now }
        val first = DemoMessage.Text("0".repeat(32), " first ")
        ledger.remember(first)
        assertEquals(RecentTransactions.fingerprint(first), ledger[first.id]?.fingerprint)
        for (number in 1..128) {
            ledger.remember(DemoMessage.Text(number.toString(16).padStart(32, '0'), "message"))
        }
        assertNull(ledger[first.id])
        val recent = "80".padStart(32, '0')
        assertEquals(0L, ledger[recent]?.time)
        now = 600_000
        assertNull(ledger[recent])
    }
}
