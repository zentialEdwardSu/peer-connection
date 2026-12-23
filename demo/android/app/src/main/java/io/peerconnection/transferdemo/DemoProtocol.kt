package io.peerconnection.transferdemo

import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import com.google.gson.stream.JsonWriter
import java.io.StringReader
import java.io.StringWriter
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom

internal const val MAX_BOOK_BYTES = 1_073_741_824L
internal const val STREAM_BYTES = 65_536

internal enum class BookKind(val wire: String, val mime: String) {
    PDF("pdf", "application/pdf"), EPUB("epub", "application/epub+zip"),
    MOBI("mobi", "application/x-mobipocket-ebook"), AZW3("azw3", "application/vnd.amazon.ebook"),
    TXT("txt", "text/plain"), PRC("prc", "application/octet-stream"),
    AZW("azw", "application/octet-stream"), AZW1("azw1", "application/octet-stream"),
    KFX("kfx", "application/octet-stream"), AZW8("azw8", "application/octet-stream"),
    AZW4("azw4", "application/octet-stream"), TPZ("tpz", "application/octet-stream"),
    POBI("pobi", "application/octet-stream"), KDF("kdf", "application/octet-stream"),
    YJ("yj", "application/octet-stream"), FILE("file", "application/octet-stream");

    companion object {
        fun fromWire(value: String): BookKind? = entries.firstOrNull { it.wire == value }
    }
}

internal enum class DemoError(val wire: String) {
    BAD_REQUEST("bad_request"), VERSION("version"), MISMATCH("mismatch"), BUSY("busy"),
    REJECTED("rejected"), EXPIRED("expired"), UNSAFE_NAME("unsafe_name"),
    UNSUPPORTED_FILE_TYPE("unsupported_file_type"), TOO_LARGE("too_large"), NO_SPACE("no_space"),
    IO("io"), HASH("hash"), LENGTH("length"), CANCELLED("cancelled"), UNKNOWN_ID("unknown_id"), CONFLICT("conflict");

    companion object {
        fun fromWire(value: String): DemoError? = entries.firstOrNull { it.wire == value }
    }
}

internal class DemoFailure(val reason: DemoError, val requestId: String? = null) : IllegalArgumentException(reason.wire)

internal enum class BookState(val wire: String) {
    RECEIVING("receiving"), VERIFYING("verifying"), SAVED("saved"), CANCELLED("cancelled"), FAILED("failed")
}

internal data class BookOffer(val id: String, val name: String, val kind: BookKind, val size: Long, val sha256: String)
internal data class BookOutcome(val state: BookState, val size: Long? = null, val sha256: String? = null, val error: DemoError? = null) {
    companion object {
        fun saved(book: BookOffer) = BookOutcome(BookState.SAVED, book.size, book.sha256)
        fun failed(reason: DemoError) = BookOutcome(BookState.FAILED, error = reason)
    }
}

internal sealed interface DemoMessage {
    val id: String? get() = null
    data class Hello(val platform: String, val network: String, val seen: String? = null) : DemoMessage
    data class Offer(val book: BookOffer) : DemoMessage { override val id get() = book.id }
    data class Progress(override val id: String, val bytes: Long) : DemoMessage
    data class Status(override val id: String) : DemoMessage
    data class Cancel(override val id: String) : DemoMessage
    data object Idle : DemoMessage
}

internal data class DemoReply(
    val id: String? = null,
    val error: DemoError? = null,
    val platform: String? = null,
    val network: String? = null,
    val outcome: BookOutcome? = null,
)

internal object DemoProtocol {
    const val PIPE_PREFIX = "mercury.file.v2/"
    const val MAX_JSON = 32 * 1024
    private val hex = "0123456789abcdef"
    private val integer = Regex("-?(0|[1-9][0-9]*)")
    private val random = SecureRandom()
    private val platforms = setOf("windows", "android", "kindle")
    private val networks = setOf("lan", "p2p", "auto")

    fun newId(): String = ByteArray(16).also(random::nextBytes).toHex()
    fun isId(value: String): Boolean = isHex(value, 32)
    fun pipeName(id: String): String = PIPE_PREFIX + id.also { require(isId(it)) }
    fun pipeId(name: String): String? = name.takeIf { it.startsWith(PIPE_PREFIX) }?.drop(PIPE_PREFIX.length)?.takeIf(::isId)

    fun encode(message: DemoMessage): ByteArray {
        val fields = linkedMapOf<String, Any>("v" to 2L)
        fields["op"] = when (message) {
            is DemoMessage.Hello -> "mercury.hello"
            is DemoMessage.Offer -> "file.offer"
            is DemoMessage.Progress -> "file.progress"
            is DemoMessage.Status -> "file.status"
            is DemoMessage.Cancel -> "file.cancel"
            DemoMessage.Idle -> "idle"
        }
        message.id?.let { fields["id"] = it }
        when (message) {
            is DemoMessage.Hello -> {
                fields.putAll(mapOf("platform" to message.platform, "network" to message.network))
                message.seen?.let { fields["seen"] = it }
            }
            is DemoMessage.Offer -> fields.putAll(mapOf("name" to message.book.name, "kind" to message.book.kind.wire,
                "size" to message.book.size, "sha256" to message.book.sha256))
            is DemoMessage.Progress -> fields["bytes"] = message.bytes
            else -> Unit
        }
        request(fields)
        return render(fields)
    }

    fun decode(bytes: ByteArray): DemoMessage {
        val fields = parse(bytes)
        return try {
            request(fields)
        } catch (failure: DemoFailure) {
            throw DemoFailure(failure.reason, (fields["id"] as? String)?.takeIf(::isId))
        }
    }

    fun encodeReply(reply: DemoReply): ByteArray {
        val fields = linkedMapOf<String, Any>("v" to 2L, "ok" to (reply.error == null))
        reply.id?.let { fields["id"] = it }
        reply.error?.let { fields["error"] = it.wire }
        reply.platform?.let { fields["platform"] = it }
        reply.network?.let { fields["network"] = it }
        reply.outcome?.let { state ->
            fields["state"] = state.state.wire
            state.size?.let { fields["size"] = it }
            state.sha256?.let { fields["sha256"] = it }
            state.error?.let { fields["error"] = it.wire }
        }
        return render(fields)
    }

    fun decodeReply(bytes: ByteArray, forMessage: DemoMessage): DemoReply {
        val fields = parse(bytes)
        version(fields)
        val id = fields["id"] as? String
        val ok = fields["ok"] as? Boolean ?: fail()
        if (!ok && id == null && !fields.containsKey("id")) {
            shape(fields, "v", "ok", "error")
            val reason = error(fields)
            if (forMessage.id != null && reason != DemoError.BAD_REQUEST && reason != DemoError.VERSION) fail()
            return DemoReply(error = reason)
        }
        if (id != forMessage.id || (id != null && !isId(id))) fail()
        val keys = if (id == null) arrayOf("v", "ok") else arrayOf("v", "ok", "id")
        if (!ok) {
            shape(fields, *keys, "error")
            return DemoReply(id, error(fields))
        }
        return when (forMessage) {
            is DemoMessage.Hello -> {
                shape(fields, *keys, "platform", "network")
                DemoReply(id, platform = choice(fields, "platform", platforms), network = choice(fields, "network", networks))
            }
            is DemoMessage.Status, is DemoMessage.Cancel -> {
                val state = BookState.entries.firstOrNull { it.wire == fields["state"] } ?: fail()
                val outcome = when (state) {
                    BookState.SAVED -> {
                        shape(fields, *keys, "state", "size", "sha256")
                        BookOutcome(state, size(fields), hash(fields))
                    }
                    BookState.FAILED -> {
                        shape(fields, *keys, "state", "error")
                        BookOutcome.failed(error(fields))
                    }
                    else -> {
                        shape(fields, *keys, "state")
                        BookOutcome(state)
                    }
                }
                DemoReply(id, outcome = outcome)
            }
            is DemoMessage.Offer -> {
                shape(fields, *keys)
                DemoReply(id)
            }
            else -> fail()
        }
    }

    private fun request(fields: Map<String, Any>): DemoMessage {
        version(fields)
        return when (fields["op"]) {
            "mercury.hello" -> {
                val network = choice(fields, "network", networks)
                val platform = choice(fields, "platform", platforms)
                if (network == "auto") {
                    shape(fields, "v", "op", "platform", "network")
                    DemoMessage.Hello(platform, network)
                } else {
                    shape(fields, "v", "op", "platform", "network", "seen")
                    DemoMessage.Hello(platform, network, string(fields, "seen").also { if (!isHex(it, 8)) fail() })
                }
            }
            "file.offer" -> {
                shape(fields, "v", "op", "id", "name", "kind", "size", "sha256")
                val name = string(fields, "name")
                if (utf8(name).size !in 1..180) fail()
                val kind = BookKind.fromWire(string(fields, "kind"))?.takeUnless { it == BookKind.EPUB } ?: throw DemoFailure(DemoError.UNSUPPORTED_FILE_TYPE)
                val bytes = size(fields)
                if (kind != BookKind.FILE && bytes == 0L) throw DemoFailure(DemoError.UNSUPPORTED_FILE_TYPE)
                if (kind != BookKind.FILE && bytes > MAX_BOOK_BYTES) throw DemoFailure(DemoError.TOO_LARGE)
                DemoMessage.Offer(BookOffer(id(fields), name, kind, bytes, hash(fields)))
            }
            "file.progress" -> {
                shape(fields, "v", "op", "id", "bytes")
                val progress = fields["bytes"] as? Long ?: fail()
                if (progress < 0) fail()
                DemoMessage.Progress(id(fields), progress)
            }
            "file.status", "file.cancel" -> {
                shape(fields, "v", "op", "id")
                if (fields["op"] == "file.status") DemoMessage.Status(id(fields)) else DemoMessage.Cancel(id(fields))
            }
            "idle" -> {
                shape(fields, "v", "op")
                DemoMessage.Idle
            }
            else -> fail()
        }
    }

    private fun parse(bytes: ByteArray): Map<String, Any> {
        if (bytes.isEmpty() || bytes.size > MAX_JSON) fail()
        try {
            val text = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
            if (text.startsWith('\uFEFF')) fail()
            JsonReader(StringReader(text)).use { input ->
                input.strictness = Strictness.STRICT
                val result = LinkedHashMap<String, Any>()
                input.beginObject()
                while (input.hasNext()) {
                    val key = input.nextName()
                    if (result.size == 12 || key in result) fail()
                    val value = when (input.peek()) {
                        JsonToken.STRING -> input.nextString().also { utf8(it) }
                        JsonToken.NUMBER -> input.nextString().takeIf(integer::matches)?.toLongOrNull() ?: fail()
                        JsonToken.BOOLEAN -> input.nextBoolean()
                        else -> fail()
                    }
                    result[key] = value
                }
                input.endObject()
                if (input.peek() != JsonToken.END_DOCUMENT) fail()
                return result
            }
        } catch (failure: DemoFailure) {
            throw failure
        } catch (_: Exception) {
            fail()
        }
    }

    private fun render(fields: Map<String, Any>): ByteArray {
        val output = StringWriter()
        JsonWriter(output).use { json ->
            json.beginObject()
            for ((name, value) in fields) {
                json.name(name)
                when (value) {
                    is String -> json.value(value)
                    is Boolean -> json.value(value)
                    is Long -> json.value(value)
                    else -> error("Invalid JSON field type")
                }
            }
            json.endObject()
        }
        return utf8(output.toString()).also { if (it.size > MAX_JSON) fail() }
    }

    private fun shape(fields: Map<String, Any>, vararg keys: String) {
        if (fields.keys != keys.toSet()) fail()
    }

    private fun version(fields: Map<String, Any>) {
        val version = fields["v"] as? Long ?: fail()
        if (version != 2L) throw DemoFailure(DemoError.VERSION)
    }

    private fun string(fields: Map<String, Any>, key: String) = fields[key] as? String ?: fail()
    private fun choice(fields: Map<String, Any>, key: String, allowed: Set<String>) = string(fields, key).takeIf { it in allowed } ?: fail()
    private fun id(fields: Map<String, Any>) = string(fields, "id").takeIf(::isId) ?: fail()
    private fun hash(fields: Map<String, Any>) = string(fields, "sha256").takeIf { isHex(it, 64) } ?: fail()
    private fun size(fields: Map<String, Any>): Long {
        val size = fields["size"] as? Long ?: fail()
        if (size < 0L) fail()
        return size
    }
    private fun error(fields: Map<String, Any>) = DemoError.fromWire(string(fields, "error")) ?: fail()
    private fun isHex(value: String, length: Int) = value.length == length && value.all { it in hex }
    private fun fail(): Nothing = throw DemoFailure(DemoError.BAD_REQUEST)

    fun utf8(value: String): ByteArray = try {
        val bytes = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(value))
        ByteArray(bytes.remaining()).also(bytes::get)
    } catch (_: Exception) {
        fail()
    }
}

internal fun ByteArray.toHex(): String = buildString(size * 2) {
    for (byte in this@toHex) {
        val value = byte.toInt() and 255
        append("0123456789abcdef"[value ushr 4])
        append("0123456789abcdef"[value and 15])
    }
}
