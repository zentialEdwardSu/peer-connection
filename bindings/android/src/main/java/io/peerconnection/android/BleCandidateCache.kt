package io.peerconnection.android

import java.util.UUID

/** Used with the owning generation's lock held. Cache keys never expose radio addresses. */
internal class BleCandidateCache(
  private val nextId: () -> Long,
  private val now: () -> Long,
  private val ttlMillis: Long = 15_000,
  private val capacity: Int = 32,
) {
  data class Entry(val id: Long, val peer: DiscoveredBlePeer, val seen: Long,
    val service: UUID?, val reported: Long)
  private val entries = LinkedHashMap<String, Entry>()

  fun update(peer: DiscoveredBlePeer, service: UUID? = null): Entry? {
    val time = now()
    expire(time)
    val previous = entries.remove(peer.address)
    val merged = when {
      service == null && previous != null -> mergeDiscoveredBlePeer(previous.peer, peer)
      service != null && previous != null && previous.service == service -> peer.copy(
        manufacturerData = peer.manufacturerData ?: previous.peer.manufacturerData,
        connectable = peer.connectable ?: previous.peer.connectable,
      )
      else -> peer
    }
    if (entries.size == capacity) entries.remove(entries.keys.first())
    val report = previous == null || previous.peer != merged || service != null && time - previous.reported >= 2_000
    val entry = Entry(previous?.id ?: nextId(), merged, time, service, if (report) time else checkNotNull(previous).reported)
    entries[peer.address] = entry
    return entry.takeIf { report }
  }

  fun connectable(id: Long): DiscoveredBlePeer? = selection(id, null)?.peer

  fun selection(id: Long, expectedService: UUID?): Entry? {
    expire(now())
    return entries.values.firstOrNull { it.id == id && it.service == expectedService && it.peer.connectable != false }
  }

  private fun expire(time: Long) {
    entries.values.removeAll { time - it.seen >= ttlMillis }
  }
}
