package com.betterhv.peer.android;

/** Desktop test double for the three platform callbacks used by the socket smoke. */
public final class AndroidPlatform {
    private boolean closed;

    public byte[] protect(byte[] bytes) {
        return bytes.clone();
    }

    public byte[] unprotect(byte[] bytes) {
        return bytes.clone();
    }

    public void close() {
        closed = true;
    }

    public boolean isClosed() {
        return closed;
    }
}
