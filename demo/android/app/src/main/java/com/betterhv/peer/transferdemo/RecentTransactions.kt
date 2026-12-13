package com.betterhv.peer.transferdemo

import java.security.MessageDigest

/** The owner serializes changes with the same lock as the single file slot. */
internal class RecentTransactions(private val now: () -> Long) {
    data class Entry(val fingerprint: String, val file: BookOutcome?, val reply: DemoError?, val time: Long)
    private val records = LinkedHashMap<String, Entry>()

    operator fun get(id: String): Entry? {
        expire()
        return records[id]
    }

    fun remember(message: DemoMessage, file: BookOutcome? = null, reply: DemoError? = null) {
        val id = checkNotNull(message.id)
        expire()
        records[id] = Entry(fingerprint(message), file, reply, now())
        if (records.size > 128) records.remove(records.keys.first())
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
