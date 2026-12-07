package com.betterhv.transport.core.session

import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.codec.RecordCodec
import java.util.concurrent.ConcurrentHashMap

/** Converts peripheral callbacks into bounded record links, one per GATT peer. */
class BleControlLinks(
  private val send: suspend (String, ByteArray) -> Unit,
  private val accept: (RecordLink) -> Unit,
  private val defaultRecordBytes: Int = DEFAULT_RECORD_BYTES,
  private val config: TransportConfig = TransportConfig.DEFAULT,
) : AutoCloseable {
  private val links = ConcurrentHashMap<String, ChannelRecordLink>()
  private val sizes = ConcurrentHashMap<String, Int>()

  @Synchronized
  fun onRecord(peer: String, record: ByteArray) {
    // A successful write establishes a lower bound even when the stack omits MTU callbacks.
    val recordBytes = record.size.coerceAtMost(MAX_RECORD_BYTES)
    val size = maxOf(sizes[peer] ?: defaultRecordBytes, recordBytes)
    sizes[peer] = size
    val previous = links[peer]
    if (previous != null && startsControlFlight(record)) previous.close()
    val link = links[peer] ?: open(peer)
    link.maxRecordBytes = size
    if (!link.offer(record)) link.close()
  }

  private fun startsControlFlight(record: ByteArray): Boolean {
    val flags = record.getOrNull(3)?.toInt() ?: return false
    if (flags and (RecordCodec.FLAG_HELLO or RecordCodec.FLAG_PAIRING) == 0) return false
    val fragment = runCatching { RecordCodec.parse(record, config) }.getOrNull() ?: return false
    return fragment.index == 0 && !fragment.header.isResponse && fragment.header.messageId == 1
  }

  private fun open(peer: String): ChannelRecordLink {
    lateinit var link: ChannelRecordLink
    link = ChannelRecordLink(
      PeerConnection.LABEL_BLE, sizes[peer] ?: defaultRecordBytes, { send(peer, it) },
      onClose = { links.remove(peer, link) },
    )
    links[peer] = link
    try {
      accept(PhysicalBleLink(link))
    } catch (error: Throwable) {
      link.close()
      throw error
    }
    return link
  }

  @Synchronized
  fun onMtu(peer: String, mtu: Int) {
    val size = (mtu - 3).coerceIn(20, MAX_RECORD_BYTES)
    sizes[peer] = size
    links[peer]?.maxRecordBytes = size
  }

  @Synchronized
  fun onDisconnected(peer: String) {
    sizes.remove(peer)
    links.remove(peer)?.close()
  }

  @Synchronized
  override fun close() {
    links.values.forEach { it.close() }
    links.clear()
    sizes.clear()
  }

  companion object {
    private const val DEFAULT_RECORD_BYTES = 244
    private const val MAX_RECORD_BYTES = 512
  }
}
