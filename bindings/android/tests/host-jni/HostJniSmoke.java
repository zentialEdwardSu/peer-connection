package com.betterhv.peer.android;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Runs the real Kotlin bridge and Rust shared library on a desktop JDK. */
public final class HostJniSmoke {
    private static final long TIMEOUT_MS = 5_000;

    public static void main(String[] args) throws Exception {
        Path directory = Files.createTempDirectory("v5-host-jni");
        ExecutorService io = Executors.newFixedThreadPool(2);
        AndroidPlatform serverPlatform = new AndroidPlatform();
        AndroidPlatform clientPlatform = new AndroidPlatform();
        long server = 0;
        long client = 0;
        try {
            server = NativeBridge.open(directory.resolve("server").toString(), serverPlatform, 0);
            client = NativeBridge.open(directory.resolve("client").toString(), clientPlatform, 0);
            byte[] hostIdentity = NativeBridge.peerId(server, false);
            byte[] clientIdentity = NativeBridge.peerId(client, false);
            check(hostIdentity.length == 32 && clientIdentity.length == 32, "peer ID lengths");
            check(!Arrays.equals(hostIdentity, clientIdentity), "independent identities");
            verifyWirelessRequestReuse(server);

            long listener = NativeBridge.host(server, "127.0.0.1:0", false);
            String endpoint = NativeBridge.hostAddress(listener, false);
            String invitation = NativeBridge.invite(listener);
            long paired = NativeBridge.pair(client, endpoint, invitation);
            long accepted = NativeBridge.accept(listener, TIMEOUT_MS);
            check(Arrays.equals(hostIdentity, NativeBridge.peerId(paired, true)), "server authentication");
            check(Arrays.equals(clientIdentity, NativeBridge.peerId(accepted, true)), "client authentication");
            NativeBridge.close(paired);
            NativeBridge.close(accepted);
            NativeBridge.close(client);
            check(clientPlatform.isClosed(), "client platform close callback");

            clientPlatform = new AndroidPlatform();
            client = NativeBridge.open(directory.resolve("client").toString(), clientPlatform, 0);
            check(Arrays.equals(clientIdentity, NativeBridge.peerId(client, false)), "persistent client identity");
            long clientPeer = NativeBridge.connect(client, endpoint, hostIdentity, false);
            long serverPeer = NativeBridge.accept(listener, TIMEOUT_MS);

            Future<byte[]> reply = io.submit(() -> NativeBridge.call(clientPeer, bytes("request"), TIMEOUT_MS));
            NativePeerEvent call = NativeBridge.poll(serverPeer, TIMEOUT_MS);
            check(call != null && call.getKind() == 1, "inbound call type");
            check(Arrays.equals(call.getPayload(), bytes("request")), "call payload");
            NativeBridge.reply(call.getToken(), bytes("reply"));
            check(Arrays.equals(reply.get(TIMEOUT_MS, TimeUnit.MILLISECONDS), bytes("reply")), "call reply");

            Future<Long> pipe = io.submit(() -> NativeBridge.openPipe(clientPeer, "jni-smoke", TIMEOUT_MS));
            NativePeerEvent offer = NativeBridge.poll(serverPeer, TIMEOUT_MS);
            check(offer != null && offer.getKind() == 2 && "jni-smoke".equals(offer.getName()), "pipe offer");
            long hostPipe = NativeBridge.acceptPipe(offer.getToken());
            long clientPipe = pipe.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            NativeBridge.writePipe(clientPipe, bytes("upstream"));
            NativeBridge.finishPipe(clientPipe);
            check(Arrays.equals(NativeBridge.readPipe(hostPipe, TIMEOUT_MS), bytes("upstream")), "pipe bytes");
            check(NativeBridge.readPipe(hostPipe, TIMEOUT_MS) == null, "pipe EOF");
            NativeBridge.writePipe(hostPipe, bytes("downstream"));
            check(Arrays.equals(NativeBridge.readPipe(clientPipe, TIMEOUT_MS), bytes("downstream")), "remaining pipe half");
            NativeBridge.close(clientPipe);
            NativeBridge.close(hostPipe);

            verifyPipeCloseCancelsIo(io, clientPeer, serverPeer);

            NativeBridge.close(server);
            check(serverPlatform.isClosed(), "server platform close callback");
            try {
                NativeBridge.peerId(serverPeer, true);
                throw new AssertionError("closed runtime still owns peer handle");
            } catch (Exception error) {
                check(error instanceof IOException, "native invalid handle becomes IOException");
            }
        } finally {
            NativeBridge.close(server);
            NativeBridge.close(client);
            io.shutdownNow();
            check(io.awaitTermination(TIMEOUT_MS, TimeUnit.MILLISECONDS), "client worker stopped");
            try (var paths = Files.walk(directory)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                    Files.delete(path);
                }
            }
        }
    }

    private static void verifyWirelessRequestReuse(long runtime) {
        final long request = 23;
        long previous = NativeBridge.schedulePreparation(runtime, request, TIMEOUT_MS);
        long next = NativeBridge.schedulePreparation(runtime, request, TIMEOUT_MS);
        check(previous != next, "reused request ID requires a new generation");
        NativeBridge.cancelPreparation(runtime, request, previous);
        expectPreparationFailure(runtime, request, previous, "cancelled or unavailable");
        expectPreparationFailure(runtime, request, next, "invalid Android Wi-Fi role");
        expectPreparationFailure(runtime, request, next, "cancelled or unavailable");
    }

    private static void expectPreparationFailure(long runtime, long request, long generation, String message) {
        try {
            NativeBridge.prepare(runtime, request, generation, -1, null, null, null);
            throw new AssertionError("invalid wireless operation succeeded");
        } catch (Exception error) {
            check(error instanceof IOException && error.getMessage().contains(message),
                  "wireless operation failure, got " + error);
        }
    }

    private static void verifyPipeCloseCancelsIo(ExecutorService io, long clientPeer, long serverPeer)
            throws Exception {
        Future<Long> opening = io.submit(() -> NativeBridge.openPipe(clientPeer, "close-race", TIMEOUT_MS));
        NativePeerEvent offer = NativeBridge.poll(serverPeer, TIMEOUT_MS);
        check(offer != null && offer.getKind() == 2, "close-race pipe offer");
        long hostPipe = NativeBridge.acceptPipe(offer.getToken());
        long clientPipe = opening.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
        try {
            Future<?> reading = io.submit(() -> NativeBridge.readPipe(clientPipe, 120_000));
            Future<?> writing = io.submit(() -> {
                byte[] chunk = new byte[1_048_576];
                for (int i = 0; i < 16; ++i) {
                    NativeBridge.writePipe(clientPipe, chunk);
                }
            });
            checkPending(reading, "read must wait without incoming data");
            checkPending(writing, "write must wait for remote flow control");
            NativeBridge.close(clientPipe);
            checkCancelled(reading);
            checkCancelled(writing);

            try {
                for (int i = 0; i < 256; ++i) {
                    byte[] data = NativeBridge.readPipe(hostPipe, TIMEOUT_MS);
                    check(data != null, "remote pipe must be reset instead of cleanly finished");
                }
                throw new AssertionError("remote pipe never saw reset");
            } catch (Exception error) {
                check(error instanceof IOException && error.getMessage().contains("rejected"),
                      "remote pipe receives reset, got " + error);
            }
        } finally {
            NativeBridge.close(clientPipe);
            NativeBridge.close(hostPipe);
        }
    }

    private static void checkPending(Future<?> operation, String message) throws Exception {
        try {
            operation.get(200, TimeUnit.MILLISECONDS);
            throw new AssertionError(message);
        } catch (TimeoutException expected) {
            check(!operation.isDone(), message);
        }
    }

    private static void checkCancelled(Future<?> operation) throws Exception {
        try {
            operation.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            throw new AssertionError("I/O succeeded after closing its pipe");
        } catch (ExecutionException error) {
            check(error.getCause() instanceof IOException, "closed pipe cancels native I/O");
        }
    }

    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
