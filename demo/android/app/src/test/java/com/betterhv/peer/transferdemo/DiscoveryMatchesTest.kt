package com.betterhv.peer.transferdemo

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class DiscoveryMatchesTest {
    private val firstPin = ByteArray(32) { 1 }
    private val secondPin = ByteArray(32) { 2 }

    @Test fun matchingAThirdDeviceOnALaterPagePreventsFallbackToPairing() {
        val matches = DiscoveryMatches(1u, 0)
        matches.observe(true, emptyList())
        assertEquals(DiscoveryAuthentication.Wait, matches.authentication(0, canPair = true, canResume = true))
        matches.observe(false, listOf(firstPin))
        val resume = matches.authentication(3_000, canPair = true, canResume = true) as DiscoveryAuthentication.Resume
        assertArrayEquals(firstPin, resume.peer)
        matches.observe(true, emptyList())
        assertEquals(DiscoveryAuthentication.Wait, matches.authentication(60_000, canPair = true, canResume = true))
    }

    @Test fun conflictingPinsAcrossPagesDisableAuthenticationForThatNonce() {
        val matches = DiscoveryMatches(1u, 0)
        matches.observe(true, listOf(firstPin))
        matches.observe(false, listOf(secondPin))
        matches.observe(true, listOf(firstPin))
        assertEquals(DiscoveryAuthentication.Conflict, matches.authentication(60_000, canPair = true, canResume = true))
    }

    @Test fun unmatchedAdvertiserCanPairAfterACompleteSweep() {
        val matches = DiscoveryMatches(1u, 1_000)
        matches.observe(true, emptyList())
        matches.observe(false, emptyList())
        assertEquals(DiscoveryAuthentication.Wait, matches.authentication(48_999, canPair = true, canResume = true))
        assertEquals(DiscoveryAuthentication.Pair, matches.authentication(49_000, canPair = true, canResume = true))
        assertEquals(DiscoveryAuthentication.Unavailable, matches.authentication(49_000, canPair = false, canResume = true))
    }
}
