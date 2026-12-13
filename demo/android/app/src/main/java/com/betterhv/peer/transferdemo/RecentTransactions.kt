package com.betterhv.peer.transferdemo

import java.security.MessageDigest

/** The owner serializes changes with the same lock as the single file slot. */
internal class RecentTransactions(private val now: () -> Long) {
    data class Entry(val fingerprint: String?, val file: BookOutcome?, val time: Long)
    private val records = LinkedHashMap<String, Entry>()

    operator fun get(id: String): Entry? {
        expire()
        return records[id]
    }

    fun remember(message: DemoMessage, file: BookOutcome? = null) {
        val id = checkNotNull(message.id)
        expire()
        records[id] = Entry((message as? DemoMessage.Text)?.let(::fingerprint), file, now())
        if (records.size > 128) records.remove(records.keys.first())
    }

    // Only text is replayable. A repeated offer must query file.status instead.
    fun replay(message: DemoMessage): DemoReply? {
        val id = checkNotNull(message.id)
        val prior = this[id] ?: return null
        val sameText = message is DemoMessage.Text && prior.fingerprint == fingerprint(message)
        return DemoReply(id, if (sameText) null else DemoError.CONFLICT)
    }

    private fun expire() {
        val cutoff = now() - 600_000
        records.entries.removeAll { it.value.time <= cutoff }
    }

    companion object {
        fun fingerprint(message: DemoMessage): String = MessageDigest.getInstance("SHA-256")
            .digest(DemoProtocol.encode(message)).toHex()
    }
}
