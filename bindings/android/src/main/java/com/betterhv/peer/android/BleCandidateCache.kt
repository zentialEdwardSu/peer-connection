package com.betterhv.peer.android

/** Used with the owning generation's lock held. Cache keys never expose radio addresses. */
internal class BleCandidateCache(
  private val nextId: () -> Long,
  private val now: () -> Long,
  private val ttlMillis: Long = 15_000,
  private val capacity: Int = 32,
) {
  data class Entry(val id: Long, val peer: DiscoveredBlePeer, val seen: Long)
  private val entries = LinkedHashMap<String, Entry>()

  fun update(peer: DiscoveredBlePeer): Entry? {
    val time = now()
    expire(time)
    val previous = entries.remove(peer.address)
    val merged = previous?.let { mergeDiscoveredBlePeer(it.peer, peer) } ?: peer
    if (entries.size == capacity) entries.remove(entries.keys.first())
    val entry = Entry(previous?.id ?: nextId(), merged, time)
    entries[peer.address] = entry
    return entry.takeIf { previous?.peer != merged }
  }

  fun connectable(id: Long): DiscoveredBlePeer? {
    expire(now())
    return entries.values.firstOrNull { it.id == id }?.peer?.takeUnless { it.connectable == false }
  }

  private fun expire(time: Long) {
    entries.values.removeAll { time - it.seen >= ttlMillis }
  }
}
