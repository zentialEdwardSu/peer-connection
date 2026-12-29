package io.peerconnection.android

internal const val DEFAULT_BUSINESS_TIMEOUT = -1L

internal fun explicitBusinessTimeout(millis: Long): Long {
  require(millis in 0..120_000) { "Operation timeout must be 0–120000 ms" }
  return millis
}

/** A business medium. BLE discovery and GATT bootstrap are configured separately. */
enum class AndroidLinkMedium(internal val nativeValue: Int) {
  LAN(1), WIFI_DIRECT(2), HOTSPOT(3), USB(4), CLASSIC_BLUETOOTH(5),
}

enum class AndroidLinkProtocol(internal val nativeValue: Int) {
  TCP(1), QUIC(2), RFCOMM(3),
}

/** With no protocol, negotiation stays on the selected medium. */
data class AndroidLinkSelection(
  val medium: AndroidLinkMedium,
  val protocol: AndroidLinkProtocol? = null,
) {
  init {
    if (protocol != null) {
      require((medium == AndroidLinkMedium.CLASSIC_BLUETOOTH) == (protocol == AndroidLinkProtocol.RFCOMM)) {
        "The selected protocol cannot run on the selected medium"
      }
    }
  }

  internal fun encode(): Int = medium.nativeValue * 4 + (protocol?.nativeValue ?: 0)

  internal companion object {
    fun decode(value: Int): AndroidLinkSelection {
      val medium = AndroidLinkMedium.entries.first { it.nativeValue == value / 4 }
      val protocol = AndroidLinkProtocol.entries.firstOrNull { it.nativeValue == value % 4 }
      return AndroidLinkSelection(medium, protocol)
    }
  }
}

/** Session health timers. Recovery gets a single budget across retries. */
data class AndroidSessionTiming(
  val heartbeatIntervalMillis: Long = 2_000,
  val stallTimeoutMillis: Long = 15_000,
  val recoveryTimeoutMillis: Long = 30_000,
) {
  init {
    require(heartbeatIntervalMillis in 1..300_000 && stallTimeoutMillis in 1..300_000) {
      "Heartbeat interval and stall timeout must be 1–300000 ms"
    }
    require(recoveryTimeoutMillis in 1..300_000) { "Recovery timeout must be 1–300000 ms" }
  }
}

/** Allowed automatic recovery targets. Manual upgrades are requested on [AndroidPeer]. */
data class AndroidSessionOptions(
  val bluetoothOnly: Boolean = false,
  val fallbacks: List<AndroidLinkSelection> = emptyList(),
  val timing: AndroidSessionTiming = AndroidSessionTiming(),
) {
  internal fun encodeFallbacks(): IntArray {
    require(fallbacks.size <= 16 && fallbacks.distinct().size == fallbacks.size) {
      "Expected at most sixteen distinct fallback selections"
    }
    require(!bluetoothOnly || fallbacks.all { it.medium == AndroidLinkMedium.CLASSIC_BLUETOOTH }) {
      "Bluetooth-only sessions require Bluetooth fallback paths"
    }
    return fallbacks.map(AndroidLinkSelection::encode).toIntArray()
  }
}
