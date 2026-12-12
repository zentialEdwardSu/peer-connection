package com.betterhv.peer.android;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/** Pairs the two Rust diagnostics through desktop stand-ins for the Android radio callbacks. */
public final class BleEchoSmoke {
    private static final int TIMEOUT_MS = 5_000;
    private static final int MTU = 247;

    static void verify(ExecutorService io) throws Exception {
        verifyRounds(io, true, 2);
        verifyRounds(io, false, 1);
        verifyCallbackFailure();
        Radio idle = new Radio(true);
        io.submit(() -> AndroidBleEchoHostSmoke.verifyCancellation(idle, () -> idle.closed))
                .get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
    }

    private static void verifyRounds(ExecutorService io, boolean forced, int rounds) throws Exception {
        Radio central = new Radio(false);
        Radio peripheral = new Radio(true);
        central.peer = peripheral;
        peripheral.peer = central;
        BlockingQueue<String> progress = new LinkedBlockingQueue<>();
        long centralHandle = NativeBridge.openBle(central);
        Future<?> session = io.submit(() -> AndroidBleEchoHostSmoke.runPeripheral(peripheral, forced, rounds, progress::add));
        try {
            String mode = forced ? "23" : "negotiated";
            String ready = awaitLine(progress, "advertising=Ready ");
            check(ready.contains("mode=" + mode) && ready.contains("rounds=" + rounds), ready);
            int fragments = forced ? 15 : 1;
            int softwareMtu = forced ? 23 : MTU;
            for (int round = 1; round <= rounds; round++) {
                byte[] challenge = new byte[196];
                for (int i = 0; i < challenge.length; i++) {
                    challenge[i] = (byte) (round + i * 31);
                }
                long generation = round;
                String response = io.submit(() -> NativeBridge.bleEchoRound(centralHandle, generation, forced, challenge))
                        .get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
                check(response.startsWith("PASS mtu=" + MTU + " software_mtu=" + softwareMtu
                        + " fragments_tx=" + fragments + " fragments_rx=" + fragments + " ack_fragments=1"), response);
                awaitLine(progress, "round=" + round + " start");
                String result = awaitLine(progress, "round=" + round + " result=pass ");
                check(result.contains("negotiated_mtu=" + MTU) && result.contains("software_mtu=" + softwareMtu)
                        && result.contains("challenge_fragments=" + fragments)
                        && result.contains("echo_fragments=" + fragments) && result.contains("ack_fragments=1"), result);
            }
            String summary = awaitLine(progress, "summary ");
            check(summary.contains("completed=" + rounds + " passed=" + rounds + " requested=" + rounds), summary);
            session.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            check(peripheral.starts == 1 && peripheral.stops == 1 && peripheral.closed,
                    "Peripheral starts advertising once and cleans up the session");
            check(peripheral.largestWrite == (forced ? 20 : 204), "Peripheral echo fragment size");
        } finally {
            session.cancel(true);
            NativeBridge.close(centralHandle);
        }
    }

    private static void verifyCallbackFailure() {
        Radio radio = new Radio(true);
        long handle = NativeBridge.openBle(radio);
        RuntimeException callbackFailure = new IllegalStateException("progress callback failed");
        try {
            NativeBridge.bleEchoPeripheral(handle, 1, false, 1, line -> { throw callbackFailure; });
            throw new AssertionError("The native call returned after the progress callback failed");
        } catch (RuntimeException failure) {
            check(failure == callbackFailure, "The native call must rethrow the original callback exception");
            check(radio.stops == 1, "The native call must stop advertising after the callback fails");
        } finally {
            NativeBridge.close(handle);
        }
    }

    private static String awaitLine(BlockingQueue<String> progress, String prefix) throws InterruptedException {
        List<String> seen = new ArrayList<>();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TIMEOUT_MS);
        String line;
        while ((line = progress.poll(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) != null) {
            if (line.startsWith(prefix)) return line;
            seen.add(line);
        }
        throw new AssertionError("Expected " + prefix + ", got " + seen);
    }

    /** JNI calls these methods as it would call AndroidBleOnlyPlatform. */
    public static final class Radio implements AutoCloseable {
        private final boolean peripheral;
        private Radio peer;
        private volatile long handle;
        private volatile long generation;
        private int starts;
        private int stops;
        private int largestWrite;
        private volatile boolean closed;

        Radio(boolean peripheral) {
            this.peripheral = peripheral;
        }

        public void bleStart(long handle, long generation, int role, byte[] hint) {
            check(role == (peripheral ? 1 : 0), "BLE role matches endpoint");
            this.handle = handle;
            this.generation = generation;
            starts++;
            event(0, 0, null, 0, 0);
            if (!peripheral) event(1, 1, null, -40, 1);
        }

        public void bleConnect(long generation, long candidate) {
            check(!peripheral && generation == this.generation && candidate == 1, "Valid central connection");
            peer.event(2, generation, null, MTU, 0);
            event(2, generation, null, MTU, 0);
        }

        public void bleWrite(long generation, long link, byte[] value) {
            check(generation == this.generation, "Writes use the active generation");
            check(peripheral ? value[1] == 2 : value[1] == 1 || value[1] == 3, "Packet direction");
            largestWrite = Math.max(largestWrite, value.length);
            peer.event(4, link, value, 0, 0);
        }

        public void bleDisconnect(long generation, long link) {
            peer.event(5, link, null, 0, 0);
            event(5, link, null, 0, 0);
        }

        public void bleStop(long generation) {
            check(generation == this.generation, "Stop uses the active generation");
            stops++;
        }

        @Override
        public void close() {
            closed = true;
        }

        private void event(int kind, long id, byte[] value, int number, int flag) {
            check(NativeBridge.bleEvent(handle, generation, kind, id, value, null, number, flag),
                    "BLE event accepted (kind=" + kind + ")");
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
