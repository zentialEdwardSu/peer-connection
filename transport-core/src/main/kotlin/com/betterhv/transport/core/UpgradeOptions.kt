package com.betterhv.transport.core

class UpgradeOptions(val graceMillis: Long = 45_000L) {
  init {
    require(graceMillis in 1..60_000) { "Upgrade grace must be between 1 and 60000 ms" }
  }
}
