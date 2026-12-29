package io.peerconnection.transferdemo

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DemoDiscoveryModeTest {
    @Test fun restoredMixedApplicationModeRetainsLanAndApplicationPairing() {
        val mixed = DemoDiscoveryMode.MIXED_APPLICATION
        val restored = DemoDiscoveryMode.stored(mixed.name)
        assertEquals(mixed, restored)
        assertFalse(restored.bluetoothOnly)
        assertFalse(restored.classicHost)
        assertTrue(restored.applicationPairing)
    }

    @Test fun restoredApplicationModesKeepTheirTransportAndRole() {
        val discovery = DemoDiscoveryMode.stored(DemoDiscoveryMode.BLUETOOTH_APPLICATION.name)
        assertTrue(discovery.applicationPairing)
        assertTrue(discovery.bluetoothOnly)
        assertFalse(discovery.classicHost)

        val host = DemoDiscoveryMode.stored(DemoDiscoveryMode.CLASSIC_HOST_APPLICATION.name)
        assertTrue(host.applicationPairing)
        assertTrue(host.bluetoothOnly)
        assertTrue(host.classicHost)
    }

    @Test fun missingPreferenceKeepsDefaultSystemMode() {
        assertEquals(DemoDiscoveryMode.MIXED, DemoDiscoveryMode.stored(null))
        assertFalse(DemoDiscoveryMode.stored(null).applicationPairing)
    }
}
