package com.betterhv.peer.android;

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
