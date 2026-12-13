package com.betterhv.peer.android;

import java.util.Arrays;

/** Desktop test double for the three platform callbacks used by the socket smoke. */
public final class AndroidPlatform {
    private boolean closed;
    private long bleHandle;
    private long bleGeneration;
    private int bleStarts;
    private int writes;
    private int largestWrite;
    private boolean disconnectCalled;
    private boolean scanFailed;
    volatile long discoveryScan;
    volatile long discoveryAdvertisement;
    byte[] discoveryCandidate;
    boolean connectedExactDiscovery;

    public void bleStartDiscovery(long handle, long generation, int role, byte[] hint) {
        bleHandle = handle;
        if (role == 0 && hint == null) discoveryScan = generation;
        else if (role == 1 && hint != null && hint.length == 10) discoveryAdvertisement = generation;
        else throw new AssertionError("invalid discovery leg");
        NativeBridge.bleEvent(handle, generation, 0, 0, null, null, 0, 0);
    }

    public void bleConnectDiscovered(long generation, long candidate, byte[] hint) {
        if (generation != discoveryScan || candidate != 7 || discoveryAdvertisement != 0 ||
                !Arrays.equals(hint, discoveryCandidate)) throw new AssertionError("not the selected discovery service");
        connectedExactDiscovery = true;
        NativeBridge.bleEvent(bleHandle, generation, 2, 8, null, null, 247, 0);
    }

    boolean reportDiscoveryCandidate(byte[] hint) {
        discoveryCandidate = hint.clone();
        return NativeBridge.bleEvent(bleHandle, discoveryScan, 1, 7, hint, null, -45, 1);
    }

    public byte[] protect(byte[] bytes) {
        return bytes.clone();
    }

    public byte[] unprotect(byte[] bytes) {
        return bytes.clone();
    }

    public void bleStart(long handle, long generation, int role, byte[] hint) {
        bleStarts++;
        bleHandle = handle;
        bleGeneration = generation;
        writes = 0;
        largestWrite = 0;
        disconnectCalled = false;
        if (scanFailed) {
            scanFailed = false;
            NativeBridge.bleEvent(handle, generation, 6, 0, null, null, 4, 0);
            return;
        }
        NativeBridge.bleEvent(handle, generation, 0, 0, null, null, 0, 0);
        NativeBridge.bleEvent(handle, generation, 1, 1, new byte[] {4}, new byte[] {5}, -40, 1);
    }

    public void bleConnect(long generation, long candidate) {
        if (generation != bleGeneration || candidate != 1) throw new IllegalArgumentException();
        NativeBridge.bleEvent(bleHandle, generation, 2, 2, null, null, 247, 0);
    }

    public void bleWrite(long generation, long link, byte[] value) {
        if (generation != bleGeneration || link != 2) throw new IllegalArgumentException();
        writes++;
        largestWrite = Math.max(largestWrite, value.length);
        if (value[1] == 1) {
            // The real Rust diagnostic encodes and reassembles. The test double mirrors
            // each value and changes only its kind to simulate the remote echo callback.
            byte[] echoed = value.clone();
            echoed[1] = 2;
            NativeBridge.bleEvent(bleHandle, generation, 4, link, echoed, null, 0, 0);
        } else if (value[1] != 3 || value.length != 8) {
            throw new IllegalArgumentException("expected ACK");
        }
    }

    public void bleDisconnect(long generation, long link) {
        disconnectCalled = true;
        NativeBridge.bleEvent(bleHandle, generation, 5, link, null, null, 0, 0);
    }

    public void bleStop(long generation) {
        if (generation == bleGeneration) bleGeneration = 0;
        if (generation == discoveryScan) discoveryScan = 0;
        if (generation == discoveryAdvertisement) discoveryAdvertisement = 0;
    }

    int writes() { return writes; }
    int largestWrite() { return largestWrite; }
    boolean disconnectCalled() { return disconnectCalled; }
    void failNextScan() { scanFailed = true; }

    public void close() {
        closed = true;
    }

    public boolean isClosed() {
        return closed;
    }

    int bleStarts() {
        return bleStarts;
    }
}
