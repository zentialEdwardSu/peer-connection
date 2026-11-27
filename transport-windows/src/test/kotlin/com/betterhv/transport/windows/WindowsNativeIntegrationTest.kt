package com.betterhv.transport.windows

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

class WindowsNativeIntegrationTest {
  @Test fun packagedDllLoadsAndDpapiRoundTrips() {
    if (!System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) return
    JnaWindowsNativeApi.load().use { api ->
      api.configureBle(
        "b6e4f100-77b7-4d35-9f52-3b4be45c3010",
        "b6e4f110-77b7-4d35-9f52-3b4be45c3010",
        0x0B17,
      )
      val source = "Transport-native-contract".encodeToByteArray()
      val protected = api.protect(source)
      assertTrue(protected.isNotEmpty())
      assertContentEquals(source, api.unprotect(protected))
      val capabilities = api.capabilities()
      assertTrue(capabilities.dataProtection)
      if (capabilities.lan) {
        val lan = api.lanInfo()
        assertTrue(lan.ipv4.isNotBlank())
      }
    }
  }
}
