package com.betterhv.peer.transferdemo

internal sealed interface DiscoveryAuthentication {
    data class Resume(val peer: ByteArray) : DiscoveryAuthentication
    data object Pair : DiscoveryAuthentication
    data object Wait : DiscoveryAuthentication
    data object Conflict : DiscoveryAuthentication
    data object Unavailable : DiscoveryAuthentication
}

/** Retains possible pins across D1 pages. Authentication still happens during handoff. */
internal class DiscoveryMatches(val nonce: UInt, private val firstSeen: Long) {
    private var paged = false
    private var peer: ByteArray? = null
    private var conflict = false
    private var matchedCurrentPage = false

    fun observe(hasMorePages: Boolean, matches: List<ByteArray>) {
        paged = paged || hasMorePages
        matchedCurrentPage = matches.isNotEmpty()
        for (match in matches) {
            val previous = peer
            if (previous == null) peer = match.copyOf()
            else if (!previous.contentEquals(match)) conflict = true
        }
    }

    fun authentication(now: Long, canPair: Boolean, canResume: Boolean): DiscoveryAuthentication {
        if (conflict) return DiscoveryAuthentication.Conflict
        peer?.let {
            return when {
                !matchedCurrentPage -> DiscoveryAuthentication.Wait
                canResume -> DiscoveryAuthentication.Resume(it)
                else -> DiscoveryAuthentication.Unavailable
            }
        }
        // D1 carries no page count. A full sweep is 16 pages at three seconds per page.
        if (paged && now - firstSeen < 48_000) return DiscoveryAuthentication.Wait
        return if (canPair) DiscoveryAuthentication.Pair else DiscoveryAuthentication.Unavailable
    }
}
