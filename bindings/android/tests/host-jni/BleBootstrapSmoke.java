package com.betterhv.peer.android;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

/** Runs the bootstrap JNI entry points against desktop stand-ins for the Android radio. */
final class BleBootstrapSmoke {
    private static final int MTU = 517;
    private static final int PAIR_HELLO_A = 0x10;
    private static final int RESUME_INIT = 0x20;
    private static final String PAIR_CODE = "830517";
    private static final String RESUME_KEY = "deafbeef".repeat(8);

    static void verify(Path root, ExecutorService io) throws Exception {
        Path files = Files.createDirectory(root.resolve("bootstrap"));
        Path secret = files.resolve("b4_secret.txt");
        verifyInvalid(files, "missing or invalid filesDir/b4_secret.txt", "pair", 23, 1, 1);
        Files.writeString(secret, "bad-credential-marker\n");
        verifyInvalid(files, "missing or invalid filesDir/b4_secret.txt", "resume", 247, 1, 1);
        verifyInvalid(files, "invalid BLE bootstrap mode", "spoofed-mode", 23, 1, 1);
        verifyInvalid(files, "invalid BLE bootstrap MTU mode", "pair", 24, 1, 1);
        verifyInvalid(files, "BLE bootstrap requires 1 through 30 rounds", "pair", 23, 31, 1);
        verifyInvalid(files, "invalid BLE bootstrap generation", "pair", 23, 2, Long.MAX_VALUE);

        Files.writeString(secret, PAIR_CODE + "\r\n");
        verifyHandshakeStart(files, "pair", 23, PAIR_HELLO_A, PAIR_CODE);
        Files.writeString(secret, RESUME_KEY + "\n");
        verifyHandshakeStart(files, "resume", 247, RESUME_INIT, RESUME_KEY);

        Radio waiting = new Radio(false);
        io.submit(() -> AndroidBleBootstrapHostSmoke.verifyCancellation(waiting, files.toFile(),
                        () -> waiting.starts == 1, () -> waiting.closed))
                .get(5_000, TimeUnit.MILLISECONDS);
        check(waiting.connects == 0 && waiting.writes == 0, "Cancellation stopped the scan");

        verifyPeripheral(files, secret, io);
    }

    private static void verifyPeripheral(Path files, Path secret, ExecutorService io) throws Exception {
        Files.writeString(secret, "private-malformed-peripheral-credential\n");
        PeripheralRadio invalid = new PeripheralRadio(false);
        List<String> lines = new ArrayList<>();
        long invalidHandle = NativeBridge.openBle(invalid);
        try {
            Exception failure = expectFailure(() -> NativeBridge.bleBootstrapPeripheral(invalidHandle, 1, "resume",
                    247, 2, files.toString(), lines::add));
            check(failure.getMessage().equals("missing or invalid filesDir/b4_secret.txt"),
                    "Peripheral setup error must be redacted");
            check(invalid.starts == 0 && lines.size() == 2 && lines.get(1).startsWith("summary completed=0 "),
                    "Invalid credentials must precede advertising and produce one summary");
            check(lines.stream().noneMatch(line -> line.contains("private-malformed-peripheral-credential")),
                    "Malformed peripheral credentials must remain private");
        } finally {
            NativeBridge.close(invalidHandle);
        }

        Files.writeString(secret, PAIR_CODE + "\n");
        PeripheralRadio terminal = new PeripheralRadio(true);
        lines.clear();
        long terminalHandle = NativeBridge.openBle(terminal);
        try {
            expectFailure(() -> NativeBridge.bleBootstrapPeripheral(terminalHandle, 2, "pair", 23, 2,
                    files.toString(), lines::add));
            check(terminal.starts == 1 && terminal.disconnects == 1 && terminal.stops == 1,
                    "Malformed peer record must disconnect and stop advertising");
            check(lines.size() == 3 && lines.get(0).startsWith("advertising=Ready mode=pair rounds=2 ")
                    && lines.get(1).startsWith("round=1 mode=pair result=fail negotiated_mtu=517 software_mtu=23 ")
                    && lines.get(2).equals("summary completed=1 passed=0 requested=2"),
                    "Expected advertising, failed round, and one stop summary in order");
        } finally {
            NativeBridge.close(terminalHandle);
        }

        Files.writeString(secret, RESUME_KEY + "\n");
        PeripheralRadio rejectedProgress = new PeripheralRadio(false);
        long rejectedHandle = NativeBridge.openBle(rejectedProgress);
        IllegalStateException marker = new IllegalStateException("Synthetic progress failure");
        lines.clear();
        try {
            io.submit(() -> {
                try {
                    NativeBridge.bleBootstrapPeripheral(rejectedHandle, 3, "resume", 247, 2, files.toString(), line -> {
                        lines.add(line);
                        throw marker;
                    });
                    throw new AssertionError("Expected the callback exception");
                } catch (IllegalStateException thrown) {
                    check(thrown == marker, "JNI must restore the original callback exception");
                    check(rejectedProgress.starts == 1 && rejectedProgress.stops == 1 && lines.size() == 1,
                            "Failing readiness callback must promptly stop advertising without a second callback");
                }
            }).get(5_000, TimeUnit.MILLISECONDS);
        } finally {
            NativeBridge.close(rejectedHandle);
        }

        PeripheralRadio cancelled = new PeripheralRadio(false);
        io.submit(() -> AndroidBleBootstrapHostSmoke.verifyPeripheralCancellation(cancelled, files.toFile(),
                        () -> cancelled.closed))
                .get(5_000, TimeUnit.MILLISECONDS);
        check(cancelled.disconnects == 0, "Cancelled peripheral did not open a link");
    }

    private static void verifyInvalid(Path files, String expected, String mode, int mtu, int rounds,
            long generation) throws Exception {
        Radio radio = new Radio(true);
        List<String> progress = new ArrayList<>();
        long handle = NativeBridge.openBle(radio);
        try {
            Exception failure = expectFailure(() -> NativeBridge.bleBootstrapCentral(handle, generation, mode,
                    mtu, rounds, files.toString(), progress::add));
            check(failure.getMessage().equals(expected), "Expected a redacted validation error");
            check(radio.starts == 0 && radio.connects == 0, "Invalid bootstrap input must precede scan");
            check(progress.stream().noneMatch(line -> line.contains("bad-credential-marker")),
                    "Malformed file contents must not reach progress");
            if (expected.startsWith("missing")) {
                check(progress.stream().anyMatch(line -> line.startsWith("summary completed=0 passed=0 requested=1")),
                        "Missing or invalid file must produce an empty summary");
            }
        } finally {
            NativeBridge.close(handle);
        }
    }

    private static void verifyHandshakeStart(Path files, String mode, int mtu, int kind, String secret)
            throws Exception {
        Radio radio = new Radio(true);
        List<String> progress = new ArrayList<>();
        long handle = NativeBridge.openBle(radio);
        try {
            Exception failure = expectFailure(() -> NativeBridge.bleBootstrapCentral(handle, 5, mode, mtu, 2,
                    files.toString(), progress::add));
            check(failure.getMessage().equals("BLE bootstrap round failed"), "Expected the synthetic peer failure");
            check(radio.starts == 1 && radio.connects == 1 && radio.disconnects == 1 && radio.stops == 1,
                    "Failed bootstrap round must disconnect and stop before exiting");
            check(radio.firstKind == kind && radio.writes > 0 && radio.largestWrite <= mtu - 3,
                    "First handshake record must use the selected mode and software MTU");
            String outcome = "round=1 mode=" + mode + " result=fail negotiated_mtu=" + MTU
                    + " software_mtu=" + mtu;
            check(progress.size() == 2 && progress.get(0).startsWith(outcome)
                    && progress.get(0).contains("tx_fragments=" + radio.writes + " ")
                    && progress.get(1).equals("summary completed=1 passed=0 requested=2 mode=" + mode),
                    "Expected failed round telemetry and fail-fast summary");
            check(progress.stream().noneMatch(line -> line.contains(secret)),
                    "Bootstrap credentials must not reach progress");
        } finally {
            NativeBridge.close(handle);
        }
    }

    @FunctionalInterface
    private interface Operation {
        void run() throws Exception;
    }

    private static Exception expectFailure(Operation operation) throws Exception {
        try {
            operation.run();
            throw new AssertionError("Expected the bootstrap call to fail");
        } catch (IOException expected) {
            return expected;
        }
    }

    /** Called by AndroidPlatform through the same JNI method descriptors as the device adapter. */
    public static final class Radio implements AutoCloseable {
        private final boolean candidate;
        private long handle;
        private long generation;
        private volatile int starts;
        private int connects;
        private int writes;
        private int firstKind;
        private int largestWrite;
        private int disconnects;
        private int stops;
        private volatile boolean closed;

        Radio(boolean candidate) {
            this.candidate = candidate;
        }

        public void bleStart(long handle, long generation, int role, byte[] hint) {
            check(role == 0 && hint == null, "Bootstrap only starts a central scan");
            this.handle = handle;
            this.generation = generation;
            event(0, 0, 0, 0);
            if (candidate) event(1, 1, -40, 1);
            starts++;
        }

        public void bleConnect(long generation, long candidate) {
            check(generation == this.generation && candidate == 1, "Bootstrap connects to the current candidate");
            connects++;
            event(2, 2, MTU, 0);
        }

        public void bleWrite(long generation, long link, byte[] value) {
            check(generation == this.generation && link == 2, "Bootstrap writes to the active link");
            if (writes++ == 0) firstKind = Byte.toUnsignedInt(value[1]);
            largestWrite = Math.max(largestWrite, value.length);
            if (Byte.toUnsignedInt(value[4]) + 1 == Byte.toUnsignedInt(value[5])) {
                event(6, link, 4, 0);
            }
        }

        public void bleDisconnect(long generation, long link) {
            check(generation == this.generation && link == 2, "Bootstrap disconnects the active link");
            disconnects++;
            event(5, link, 0, 0);
        }

        public void bleStop(long generation) {
            check(generation == this.generation, "Bootstrap stops the active generation");
            stops++;
        }

        @Override
        public void close() {
            closed = true;
        }

        private void event(int kind, long id, int number, int flag) {
            check(NativeBridge.bleEvent(handle, generation, kind, id, null, null, number, flag),
                    "Bootstrap mock event accepted");
        }
    }

    /** Provides a subscribed central and a deliberately malformed inbound frame when requested. */
    public static final class PeripheralRadio implements AutoCloseable {
        private final boolean linkReady;
        private long handle;
        private long generation;
        private int starts;
        private int disconnects;
        private int stops;
        private volatile boolean closed;

        PeripheralRadio(boolean linkReady) {
            this.linkReady = linkReady;
        }

        public void bleStart(long handle, long generation, int role, byte[] hint) {
            check(role == 1 && hint == null, "Bootstrap peripheral advertises without credential data");
            this.handle = handle;
            this.generation = generation;
            starts++;
            event(0, 0, null, 0);
            if (linkReady) {
                event(2, 1, null, MTU);
                event(4, 1, new byte[] {0}, 0);
            }
        }

        public void bleConnect(long generation, long candidate) {
            throw new AssertionError("Bootstrap peripheral must not connect as a central");
        }

        public void bleWrite(long generation, long link, byte[] value) {
            throw new AssertionError("Malformed frame must not receive a bootstrap response");
        }

        public void bleDisconnect(long generation, long link) {
            check(generation == this.generation && link == 1, "Bootstrap disconnects the failed link");
            disconnects++;
            event(5, link, null, 0);
        }

        public void bleStop(long generation) {
            check(generation == this.generation, "Bootstrap stops the advertising generation");
            stops++;
        }

        @Override
        public void close() {
            closed = true;
        }

        private void event(int kind, long id, byte[] data, int number) {
            check(NativeBridge.bleEvent(handle, generation, kind, id, data, null, number, 0),
                    "Peripheral mock event accepted");
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
