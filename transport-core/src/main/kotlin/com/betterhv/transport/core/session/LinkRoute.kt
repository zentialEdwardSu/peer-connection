package com.betterhv.transport.core.session

import com.betterhv.transport.core.lan.TcpRecordLink

internal class PhysicalBleLink(link: RecordLink) : RecordLink by link

internal fun RecordLink.medium(): LinkMedium = when (this) {
  is PhysicalBleLink -> LinkMedium.BLE
  is TcpRecordLink -> LinkMedium.LAN
  else -> LinkMedium.OTHER
}

internal fun LinkMedium.carrier(): LinkCarrier = when (this) {
  LinkMedium.BLE -> LinkCarrier.BLE_RECORD
  LinkMedium.LAN, LinkMedium.WFD -> LinkCarrier.TCP_RECORD
  LinkMedium.OTHER -> LinkCarrier.OTHER_RECORD
}

internal enum class LinkMedium { BLE, LAN, WFD, OTHER }

internal enum class LinkCarrier { BLE_RECORD, TCP_RECORD, QUIC, OTHER_RECORD }

internal enum class LinkState { Attaching, Ready, Draining, Closed }

internal data class LinkRoute(
  val instanceId: Long,
  val generation: Long,
  val linkLabel: String,
  val medium: LinkMedium,
  val carrier: LinkCarrier,
  val interfaceLease: AutoCloseable?,
)

internal enum class UpgradeConnectionState { Active, Armed, Suspended, Closed }
