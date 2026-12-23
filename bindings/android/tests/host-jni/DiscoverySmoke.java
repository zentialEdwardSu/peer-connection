package io.peerconnection.android;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;
import kotlin.Unit;

/** Runs production discovery ownership and cancellation through the real JNI library. */
final class DiscoverySmoke {
    static void verifyNearby(Path directory) throws Exception {
        AndroidPlatform radio = new AndroidPlatform();
        long sdk = NativeBridge.open(directory.toString(), radio, 16 | 32);
        long nearby = 0;
        try {
            NativeBridge.bleStart(sdk, 1, 0, null);
            check(NativeBridge.pollBle(sdk, 1_000) != null, "the main SDK retains its legacy BLE API");
            try {
                NativeBridge.startNearby(sdk, true, true, null, 0, 0, 0, null, null, null, 5_000);
                throw new AssertionError("legacy owner silently disabled requested BLE");
            } catch (Exception failure) {
                check(failure instanceof IOException, "legacy radio conflict reported");
            }
            NativeBridge.bleStop(sdk, 1);
            try {
                NativeBridge.startNearby(sdk, false, false, null, 0, 0, 0, null, null, null, 5_000);
                throw new AssertionError("nearby discovery started with both sources disabled");
            } catch (Exception failure) {
                check(failure instanceof IOException, "disabled nearby discovery rejected");
            }
            try {
                NativeBridge.startNearby(sdk, false, true, null, 0, 0, 0, null, null, new byte[]{1}, 5_000);
                throw new AssertionError("nearby discovery accepted truncated RFCOMM configuration");
            } catch (Exception failure) {
                check(failure instanceof IOException, "truncated RFCOMM configuration rejected");
            }
            nearby = NativeBridge.startNearby(sdk, false, true, null, 0, 0, 0, null, null, null, 5_000);
            try {
                NativeBridge.pollNearby(nearby, 1_000, 0);
                throw new AssertionError("nearby LAN picker ran without an Android Network");
            } catch (Exception failure) {
                check(failure instanceof IOException && radio.discoveryScan == 0 && radio.discoveryAdvertisement == 0,
                        "LAN-only discovery reports an unavailable LAN without starting Bluetooth");
            } finally {
                NativeBridge.close(nearby);
            }

            NativeNearbyPairing pairing = new NativeNearbyPairing(new AndroidNearbyPairing(
                    continuation -> null, (code, continuation) -> false));
            nearby = NativeBridge.startNearby(sdk, true, false, null, 0, 0, 0, null, pairing, null, 5_000);
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (radio.discoveryScan == 0 && System.nanoTime() < until) Thread.sleep(10);
            check(radio.discoveryScan != 0, "BLE-only picker starts its scanner");
            check(radio.reportDiscoveryCandidate(HexFormat.of().parseHex("d21e11223344aabbccdd")),
                    "nearby candidate delivered to the scanner");
            NativeNearbyEvent event = NativeBridge.pollNearby(nearby, 5_000, 0);
            check(event != null && event.getKind() == 0 && event.getBle() && !event.getLan() && event.getRssi() == -45,
                    "BLE-only discovery event carries the stable row and source through JNI");
            final long picker = nearby;
            var waiting = java.util.concurrent.CompletableFuture.runAsync(() -> {
                try { NativeBridge.pollNearby(picker, 5_000, 0); }
                catch (Exception expected) { /* close interrupts the pending read */ }
            });
            Thread.sleep(100);
            long before = System.nanoTime();
            try {
                NativeBridge.connectNearby(picker, event.getRound() + 1, event.getRow(), 0);
                throw new AssertionError("stale picker generation accepted");
            } catch (Exception expected) {
                check(System.nanoTime() - before < TimeUnit.SECONDS.toNanos(2), "poll blocked nearby selection");
            }
            NativeBridge.close(nearby);
            waiting.get(2, TimeUnit.SECONDS);
            nearby = 0;
            until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (radio.discoveryScan != 0 && System.nanoTime() < until) Thread.sleep(10);
            check(radio.discoveryScan == 0, "closing the nearby picker releases the scanner");
        } finally {
            NativeBridge.close(nearby);
            NativeBridge.close(sdk);
        }
    }

    static void verify(Path directory) throws Exception {
        AndroidPlatform radio = new AndroidPlatform();
        long sdk = NativeBridge.open(directory.toString(), radio, 16);
        long discovery = 0;
        long selected = 0;
        long attempt = 0;
        try {
            NativeDiscoveryStart start = NativeBridge.startDiscovery(sdk, false, true, true);
            discovery = start.getHandle();
            long scan = radio.discoveryScan;
            long advertisement = radio.discoveryAdvertisement;
            check(scan > 0 && advertisement > scan && start.getHint().length == 10, "distinct active discovery legs");
            try {
                NativeBridge.pollBle(sdk, 1);
                throw new AssertionError("legacy BLE consumer read a discovery generation");
            } catch (Exception failure) {
                check(failure instanceof IOException, "discovery keeps the only event pump");
            }
            check(NativeBridge.pollDiscovery(discovery, 1).getKind() == 0, "scanner start event");
            check(NativeBridge.pollDiscovery(discovery, 1).getKind() == 1, "advertiser start event");
            try {
                NativeBridge.startDiscovery(sdk, false, true, true);
                throw new AssertionError("a second discovery took the radio");
            } catch (Exception failure) {
                check(failure instanceof IOException && radio.discoveryScan == scan, "rejected start preserves owner");
            }

            long before = System.nanoTime();
            check(NativeBridge.pollDiscovery(discovery, 1_200) == null, "quiet discovery times out");
            check(System.nanoTime() - before >= TimeUnit.MILLISECONDS.toNanos(1_150), "full discovery deadline");
            final long picker = discovery;
            final long operation = NativeBridge.beginOperation(picker);
            var waiting = java.util.concurrent.CompletableFuture.runAsync(() -> {
                try {
                    NativeBridge.pollDiscoveryOperation(picker, 10_000, operation);
                    throw new AssertionError("cancelled discovery poll returned normally");
                } catch (Exception expected) { /* cancelled */ }
            });
            Thread.sleep(100);
            NativeBridge.close(operation);
            waiting.get(2, TimeUnit.SECONDS);
            byte[] updated = NativeBridge.updateDiscovery(discovery, false, 0, 0x1234, null);
            check((updated[1] & 32) != 0 && radio.discoveryScan == scan && radio.discoveryAdvertisement > advertisement,
                    "directed update replaced the advertisement and kept the scanner");
            check(NativeBridge.pollDiscovery(discovery, 1).getKind() == 1, "replacement advertiser started");
            check(!NativeBridge.bleEvent(sdk, advertisement, 0, 0, null, null, 0, 0), "old event rejected");
            check(NativeBridge.maintainDiscovery(discovery) == null, "maintenance keeps a fresh directed invitation");

            check(radio.reportDiscoveryCandidate(HexFormat.of().parseHex("d21c11223344aabbccdd")),
                    "new advertisement delivered to the legacy scanner");
            check(NativeBridge.pollDiscovery(discovery, 1) == null, "legacy picker keeps its D1 semantics");

            byte[] paged = HexFormat.of().parseHex("d15c11223343aabbccdd");
            check(radio.reportDiscoveryCandidate(paged), "candidate with more pages reported");
            check(NativeBridge.pollDiscovery(discovery, 1).getAuthentication() == 1, "unmatched paged candidate waits");
            byte[] sameRound = HexFormat.of().parseHex("d11c11223343aabbccdd");
            check(radio.reportDiscoveryCandidate(sameRound), "candidate last page reported");
            check(NativeBridge.pollDiscovery(discovery, 1).getAuthentication() == 1, "last page keeps the round's wait");
            byte[] hint = HexFormat.of().parseHex("d11c11223344aabbccdd");
            check(radio.reportDiscoveryCandidate(hint), "candidate reported to native scanner");
            NativeDiscoveryEvent event = NativeBridge.pollDiscovery(discovery, 1);
            check(event.getKind() == 2 && Arrays.equals(hint, event.getHint()) && event.getMatches().length == 0,
                    "unverified candidate decoded by JNI");
            check(event.getAuthentication() == 2, "new non-paged round can use pairing");
            NativeDiscoverySelection selection = NativeBridge.selectDiscovery(discovery, false, event.getToken(), event.getHint());
            selected = selection.getHandle();
            check(!selection.getPeripheral() && radio.connectedExactDiscovery && radio.discoveryAdvertisement == 0,
                    "selection stops own advertisement and takes the exact GATT service");
            attempt = NativeBridge.scheduleHandoff(sdk, selected, 5_000);
            byte[] unused = "001234".getBytes(StandardCharsets.US_ASCII);
            check(!NativeBridge.provideHandoffInvitation(attempt, true, unused) && Arrays.equals(unused, new byte[6]),
                    "unrequested invitation rejected and cleared");
            NativeBridge.cancelHandoff(attempt);
            try {
                NativeBridge.establishHandoff(attempt, 0, null, new byte[] {(byte) 192, (byte) 168, 1, 10},
                        24, 1, 1, -1, new NativeHandoffCallbacks(value -> Unit.INSTANCE, (code, timeout) -> Unit.INSTANCE));
                throw new AssertionError("cancelled request established a handoff");
            } catch (Exception failure) {
                check(failure instanceof IOException, "cancelled request surfaced through JNI");
            }
            NativeBridge.close(attempt);
            attempt = 0;
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (radio.discoveryScan != 0 && System.nanoTime() < until) Thread.sleep(10);
            check(radio.discoveryScan == 0, "cancelled selection released its scan/link generation");
        } finally {
            NativeBridge.close(attempt);
            NativeBridge.close(selected);
            NativeBridge.close(discovery);
            NativeBridge.close(sdk);
        }
    }

    private static void check(boolean condition, String description) {
        if (!condition) throw new AssertionError(description);
    }
}
