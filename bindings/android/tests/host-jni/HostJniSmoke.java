package io.peerconnection.android;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Runs the real Kotlin bridge and Rust shared library on a desktop JDK. */
public final class HostJniSmoke {
    private static final long TIMEOUT_MS = 5_000;
    private static final int AUTO = 0;
    private static final int TCP = 1;
    private static final int QUIC = 2;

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
            verifyStoreReopen(directory.resolve("store-close-race"), io);
            verifyBleBridge(directory.resolve("raw-ble"));
            DiscoverySmoke.verify(directory.resolve("production-discovery"));
            DiscoverySmoke.verifyNearby(directory.resolve("nearby-discovery"));
            verifyPinRevocation(directory.resolve("revoke-client"), server, hostIdentity, io);

            long listener = NativeBridge.host(server, "127.0.0.1:0", true);
            String endpoint = NativeBridge.hostAddress(listener, false);
            check(endpoint.equals(NativeBridge.hostAddress(listener, true)), "TCP and QUIC listen on the same endpoint");
            Future<Long> accepting = io.submit(() -> NativeBridge.accept(listener, 120_000));
            checkPending(accepting, "accept waits before an invitation exists");
            io.submit(() -> NativeBridge.closeInvitation(listener)).get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            String invitation = io.submit(() -> NativeBridge.invite(listener)).get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            long paired = NativeBridge.pair(client, endpoint, invitation);
            long accepted = accepting.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            check(Arrays.equals(hostIdentity, NativeBridge.peerId(paired, true)), "server authentication");
            check(Arrays.equals(clientIdentity, NativeBridge.peerId(accepted, true)), "client authentication");
            AndroidPairedPeer[] peers = NativeBridge.pairedPeers(client);
            check(peers.length == 1 && Arrays.equals(hostIdentity, peers[0].getPeerId()), "paired peers JNI identity");
            NativeBridge.close(paired);
            NativeBridge.close(accepted);
            NativeBridge.close(client);
            check(clientPlatform.isClosed(), "client platform close callback");

            clientPlatform = new AndroidPlatform();
            client = NativeBridge.open(directory.resolve("client").toString(), clientPlatform, 0);
            check(Arrays.equals(clientIdentity, NativeBridge.peerId(client, false)), "persistent client identity");
            long clientPeer = NativeBridge.connect(client, endpoint, hostIdentity, TCP);
            long serverPeer = NativeBridge.accept(listener, TIMEOUT_MS);
            check(NativeBridge.peerLink(clientPeer) == 5 && !NativeBridge.supportsLinkChanges(clientPeer),
                    "direct TCP reports its actual link without advertising switchability");

            Future<byte[]> reply = io.submit(() -> NativeBridge.call(clientPeer, bytes("request"), -1));
            NativePeerEvent call = NativeBridge.poll(serverPeer, TIMEOUT_MS);
            check(call != null && call.getKind() == 1, "inbound call type");
            check(Arrays.equals(call.getPayload(), bytes("request")), "call payload");
            NativeBridge.reply(call.getToken(), bytes("reply"));
            check(Arrays.equals(reply.get(TIMEOUT_MS, TimeUnit.MILLISECONDS), bytes("reply")), "default budget call reply");

            Future<Long> pipe = io.submit(() -> NativeBridge.openPipe(clientPeer, "jni-smoke", TIMEOUT_MS));
            NativePeerEvent offer = NativeBridge.poll(serverPeer, TIMEOUT_MS);
            check(offer != null && offer.getKind() == 2 && "jni-smoke".equals(offer.getName()), "pipe offer");
            long hostPipe = NativeBridge.acceptPipe(offer.getToken());
            long clientPipe = pipe.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            writePipe(clientPipe, bytes("upstream"));
            NativeBridge.finishPipe(clientPipe, TIMEOUT_MS);
            check(Arrays.equals(NativeBridge.readPipe(hostPipe, TIMEOUT_MS), bytes("upstream")), "pipe bytes");
            check(NativeBridge.readPipe(hostPipe, TIMEOUT_MS) == null, "pipe EOF");
            writePipe(hostPipe, bytes("downstream"));
            check(Arrays.equals(NativeBridge.readPipe(clientPipe, TIMEOUT_MS), bytes("downstream")), "remaining pipe half");
            NativeBridge.close(clientPipe);
            NativeBridge.close(hostPipe);

            verifyPipeCloseCancelsIo(io, clientPeer, serverPeer);
            verifyPipeShutdown(io, clientPeer, serverPeer, AndroidPipeHostSmoke::verifyWriteDeadline);
            verifyPipeShutdown(io, clientPeer, serverPeer, AndroidPipeHostSmoke::verifyFinishDeadline);
            verifyPipeShutdown(io, clientPeer, serverPeer, AndroidPipeHostSmoke::verifyWriteCancellation);
            verifyRangedPipe(io, clientPeer, serverPeer, TCP);
            verifyRejectedPipe(io, clientPeer, serverPeer);
            verifyPeerOwnsPendingResources(io, clientPeer, serverPeer);
            verifyPinnedCarrier(io, client, listener, hostIdentity, AUTO, QUIC);
            verifyPinnedCarrier(io, client, listener, hostIdentity, QUIC, QUIC);

            long tcpListener = NativeBridge.host(server, "127.0.0.1:0", false);
            try {
                verifyPinnedCarrier(io, client, tcpListener, hostIdentity, AUTO, TCP);
                Future<Long> closing = io.submit(() -> NativeBridge.accept(tcpListener, 120_000));
                checkPending(closing, "accept waits before host close");
                NativeBridge.close(tcpListener);
                check(closing.get(TIMEOUT_MS, TimeUnit.MILLISECONDS) == 0, "close wakes accept");
            } finally {
                NativeBridge.close(tcpListener);
            }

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

    private static void verifyStoreReopen(Path directory, ExecutorService io) throws Exception {
        AndroidPlatform oldPlatform = new AndroidPlatform();
        long old = NativeBridge.open(directory.toString(), oldPlatform, 0);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Future<?> closing = null;
        Future<Long> opening = null;
        try {
            byte[] identity = NativeBridge.peerId(old, false);
            checkStoreInUse(directory);
            oldPlatform.pauseClose(entered, release);
            closing = io.submit(() -> NativeBridge.close(old));
            check(entered.await(TIMEOUT_MS, TimeUnit.MILLISECONDS), "old platform entered close");
            AndroidPlatform newPlatform = new AndroidPlatform();
            opening = io.submit(() -> NativeBridge.open(directory.resolve(".").toString(), newPlatform, 0));
            checkPending(opening, "open waits for the exact closing store");
            check(newPlatform.unwraps.get() == 1, "wait does not repeatedly load the protected identity");
            release.countDown();
            closing.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            long reopened = opening.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            check(newPlatform.unwraps.get() == 2, "open retries once after release");
            check(Arrays.equals(identity, NativeBridge.peerId(reopened, false)), "reopen preserves identity");
            checkStoreInUse(directory);
        } finally {
            release.countDown();
            if (closing != null) closing.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            if (opening != null) {
                try { NativeBridge.close(opening.get(TIMEOUT_MS, TimeUnit.MILLISECONDS)); }
                catch (ExecutionException ignored) { /* An already reported open failure owns no handle. */ }
            }
            NativeBridge.close(old);
        }
        Path notADirectory = Files.createFile(directory.resolve("not-a-directory"));
        try {
            NativeBridge.open(notADirectory.toString(), new AndroidPlatform(), 0);
            throw new AssertionError("open treated a regular file as a directory");
        } catch (Exception failure) {
            check(failure instanceof IOException && !(failure instanceof AndroidPeerException.StoreInUse),
                    "unrelated open errors remain distinct");
        }
    }

    private static void checkStoreInUse(Path directory) {
        AndroidPlatform duplicate = new AndroidPlatform();
        try {
            long unexpected = NativeBridge.open(directory.toString(), duplicate, 0);
            NativeBridge.close(unexpected);
            throw new AssertionError("opened a store with a live owner");
        } catch (Exception failure) {
            check(failure instanceof AndroidPeerException.StoreInUse && duplicate.unwraps.get() == 1,
                    "a live SDK keeps its exclusive store and duplicate open fails without retry");
        }
    }

    private static void verifyRejectedPipe(ExecutorService io, long clientPeer, long serverPeer) throws Exception {
        Future<Long> opening = io.submit(() -> NativeBridge.openPipe(clientPeer, "rejected", TIMEOUT_MS));
        NativePeerEvent offer = NativeBridge.poll(serverPeer, TIMEOUT_MS);
        check(offer != null && offer.getKind() == 2, "rejection pipe offer");
        NativeBridge.rejectPipe(offer.getToken(), 403, "declined");
        try {
            opening.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            throw new AssertionError("rejected pipe opened");
        } catch (ExecutionException error) {
            check(error.getCause() instanceof AndroidPeerException.Rejected rejected
                    && rejected.getCode() == 403 && rejected.getPeerMessage().equals("declined"),
                    "pipe rejection preserves its code and message");
        }
    }

    private static void verifyPeerOwnsPendingResources(ExecutorService io, long clientPeer, long serverPeer) throws Exception {
        Future<Long> opening = io.submit(() -> NativeBridge.openPipe(serverPeer, "owned", TIMEOUT_MS));
        NativePeerEvent offer = NativeBridge.poll(clientPeer, TIMEOUT_MS);
        check(offer != null && offer.getKind() == 2, "owned pipe offer");
        long pipe = NativeBridge.acceptPipe(offer.getToken());
        long remotePipe = opening.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
        try {
            long request = NativeBridge.beginOperation(pipe);
            Future<byte[]> read = io.submit(() -> NativeBridge.readPipeOperation(pipe, 120_000, request));
            checkPending(read, "read waits before operation cancellation");
            NativeBridge.close(request);
            checkCancelled(read);
            writePipe(remotePipe, bytes("still open"));
            check(Arrays.equals(NativeBridge.readPipe(pipe, TIMEOUT_MS), bytes("still open")),
                    "cancelling the read leaves the pipe usable");

            Future<byte[]> calling = io.submit(() -> NativeBridge.call(serverPeer, bytes("pending"), TIMEOUT_MS));
            NativePeerEvent call = NativeBridge.poll(clientPeer, TIMEOUT_MS);
            check(call != null && call.getKind() == 1, "owned call request");
            NativeBridge.close(clientPeer);
            checkCancelled(calling);
            try {
                NativeBridge.pipeCarrier(pipe);
                throw new AssertionError("closed peer retained its pipe handle");
            } catch (Exception error) {
                check(error instanceof IOException, "closed peer removed its pipe");
            }
            try {
                NativeBridge.reply(call.getToken(), bytes("too late"));
                throw new AssertionError("closed peer retained its call handle");
            } catch (Exception error) {
                check(error instanceof IOException && error.getMessage().contains("invalid JNI handle"),
                        "closed peer removed its call before attempting reply");
            }
        } finally {
            NativeBridge.close(pipe);
            NativeBridge.close(remotePipe);
        }
    }

    private static void verifyPinRevocation(Path directory, long server, byte[] pinnedPeer, ExecutorService io)
            throws Exception {
        long listener = NativeBridge.host(server, "127.0.0.1:0", false);
        try {
            String endpoint = NativeBridge.hostAddress(listener, false);
            long client = NativeBridge.open(directory.toString(), new AndroidPlatform(), 0);
            try {
                String invite = NativeBridge.invite(listener);
                Future<Long> accepting = io.submit(() -> NativeBridge.accept(listener, TIMEOUT_MS));
                long paired = NativeBridge.pair(client, endpoint, invite);
                try {
                    NativeBridge.close(accepting.get(TIMEOUT_MS, TimeUnit.MILLISECONDS));
                    check(NativeBridge.revoke(client, pinnedPeer), "stored pin revoked");
                } finally {
                    NativeBridge.close(paired);
                }
            } finally {
                NativeBridge.close(client);
            }
            long reopened = NativeBridge.open(directory.toString(), new AndroidPlatform(), 0);
            try {
                check(!NativeBridge.revoke(reopened, pinnedPeer), "revocation persists across protected store reopen");
                check(NativeBridge.pairedPeers(reopened).length == 0, "revoked peer was removed from the paired list");
                try {
                    long connected = NativeBridge.connect(reopened, endpoint, pinnedPeer, TCP);
                    NativeBridge.close(connected);
                    throw new AssertionError("revoked peer reconnected");
                } catch (Exception failure) {
                    check(failure instanceof AndroidPeerException.UntrustedPeer, "revoked pin blocks reconnection: " + failure);
                }
            } finally {
                NativeBridge.close(reopened);
            }
        } finally {
            NativeBridge.close(listener);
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

    private static void verifyPinnedCarrier(
            ExecutorService io, long runtime, long listener, byte[] identity,
            int policy, int expectedCarrier) throws Exception {
        String endpoint = NativeBridge.hostAddress(listener, false);
        long client = NativeBridge.connect(runtime, endpoint, identity, policy);
        long host = NativeBridge.accept(listener, TIMEOUT_MS);
        try {
            verifyRangedPipe(io, client, host, expectedCarrier);
        } finally {
            NativeBridge.close(client);
            NativeBridge.close(host);
        }
    }

    private static void verifyRangedPipe(ExecutorService io, long client, long host, int expectedCarrier)
            throws Exception {
        Future<Long> opening = io.submit(() -> NativeBridge.openPipe(client, "ranged", TIMEOUT_MS));
        NativePeerEvent offer = NativeBridge.poll(host, TIMEOUT_MS);
        check(offer != null && offer.getKind() == 2 && "ranged".equals(offer.getName()), "ranged pipe offer");
        long hostPipe = NativeBridge.acceptPipe(offer.getToken());
        long clientPipe = opening.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
        try {
            check(NativeBridge.pipeCarrier(hostPipe) == expectedCarrier
                    && NativeBridge.pipeCarrier(clientPipe) == expectedCarrier,
                  "both ends selected the expected carrier " + expectedCarrier);
            int offset = 7;
            int payloadLength = 512 * 1024 + 31;
            byte[] input = new byte[offset + payloadLength + 5];
            for (int i = 0; i < input.length; i++) {
                input[i] = (byte) (i * 31 + 17);
            }
            byte[] scratch = new byte[64 * 1024 + 11];
            expectRangeFailure(() -> NativeBridge.readPipeInto(hostPipe, scratch, -1, 3, TIMEOUT_MS));
            expectRangeFailure(() -> NativeBridge.writePipe(clientPipe, input, 7, Integer.MAX_VALUE, TIMEOUT_MS));
            check(NativeBridge.readPipeInto(hostPipe, scratch, scratch.length, 0, TIMEOUT_MS) == 0,
                  "empty read range");
            Future<?> sending = io.submit(() -> {
                NativeBridge.writePipe(clientPipe, input, offset, payloadLength, TIMEOUT_MS);
                NativeBridge.finishPipe(clientPipe, TIMEOUT_MS);
            });
            int total = 0;
            while (true) {
                Arrays.fill(scratch, (byte) 0x69);
                int count = NativeBridge.readPipeInto(hostPipe, scratch, 3, scratch.length - 5, TIMEOUT_MS);
                check(scratch[0] == 0x69 && scratch[2] == 0x69 && scratch[3 + count] == 0x69,
                      "read preserves bytes outside the returned range");
                if (count == 0) break;
                check(total + count <= payloadLength, "read did not include bytes outside the write range");
                for (int i = 0; i < count; i++) {
                    check(scratch[3 + i] == input[offset + total + i], "ranged payload at " + (total + i));
                }
                total += count;
            }
            check(total == payloadLength, "ranged transfer complete at FIN");
            sending.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } finally {
            NativeBridge.close(clientPipe);
            NativeBridge.close(hostPipe);
        }
    }

    private static void verifyBleBridge(Path directory) {
        AndroidPlatform radio = new AndroidPlatform();
        long handle = NativeBridge.open(directory.toString(), radio, 0);
        try {
            radio.failNextScan();
            NativeBridge.bleStart(handle, 1, 0, null);
            AndroidBleEvent failed = NativeBridge.pollBle(handle, TIMEOUT_MS);
            check(failed.getKind() == AndroidBleEvent.Kind.FAILED, "terminal scan failure");
            check(failed.getFailure() == AndroidBleFailure.PLATFORM, "terminal scan failure reason");
            NativeBridge.bleStart(handle, 2, 0, null);
            AndroidBleEvent started = NativeBridge.pollBle(handle, TIMEOUT_MS);
            check(started.getKind() == AndroidBleEvent.Kind.STARTED, "scan restart");
            AndroidBleCandidate candidate = NativeBridge.pollBle(handle, TIMEOUT_MS).getCandidate();
            check(candidate.getRssi() == -40 && candidate.getConnectable(), "candidate metadata");
            check(Arrays.equals(candidate.getServiceData(), new byte[] {4}), "service data");
            check(Arrays.equals(candidate.getManufacturerData(), new byte[] {5}), "manufacturer data");
            check(!NativeBridge.bleEvent(handle, 1, 2, 2, null, null, 247, 0), "stale generation");
            NativeBridge.bleConnect(handle, 2, 1);
            AndroidBleEvent ready = NativeBridge.pollBle(handle, TIMEOUT_MS);
            check(ready.getKind() == AndroidBleEvent.Kind.LINK_READY && ready.getMtu() == 247, "GATT link ready");
            byte[] outbound = bytes("BLE write");
            NativeBridge.bleWrite(handle, 2, 2, outbound);
            check(Arrays.equals(outbound, radio.lastBleWrite), "write reaches the Android callback");
            byte[] inbound = bytes("BLE read");
            check(NativeBridge.bleEvent(handle, 2, 4, 2, inbound, null, 0, 0), "Android reports received bytes");
            AndroidBleEvent record = NativeBridge.pollBle(handle, TIMEOUT_MS);
            check(record.getKind() == AndroidBleEvent.Kind.RECORD_RECEIVED && Arrays.equals(inbound, record.getData()),
                    "received bytes reach the BLE event queue");
            NativeBridge.bleDisconnect(handle, 2, 2);
            check(NativeBridge.pollBle(handle, TIMEOUT_MS).getKind() == AndroidBleEvent.Kind.LINK_CLOSED, "link closed");
            NativeBridge.bleStop(handle, 2);
            check(NativeBridge.pollBle(handle, TIMEOUT_MS).getKind() == AndroidBleEvent.Kind.STOPPED, "scan stop");
        } finally {
            NativeBridge.close(handle);
        }
        check(radio.isClosed(), "BLE platform close callback");
    }

    private static void expectRangeFailure(Runnable operation) {
        try {
            operation.run();
            throw new AssertionError("invalid range succeeded");
        } catch (Exception error) {
            check(error instanceof IOException, "invalid range becomes IOException");
        }
    }

    private static void writePipe(long handle, byte[] bytes) {
        NativeBridge.writePipe(handle, bytes, 0, bytes.length, TIMEOUT_MS);
    }

    private static void expectPreparationFailure(long runtime, long request, long generation, String message) {
        try {
            NativeBridge.prepare(runtime, request, generation, -1, null, null, null, 0);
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
                    writePipe(clientPipe, chunk);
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

    @FunctionalInterface
    private interface PipeShutdown {
        void verify(long local, long remote);
    }

    private static void verifyPipeShutdown(
            ExecutorService io, long clientPeer, long serverPeer, PipeShutdown test) throws Exception {
        Future<Long> opening = io.submit(() -> NativeBridge.openPipe(clientPeer, "shutdown", TIMEOUT_MS));
        NativePeerEvent offer = NativeBridge.poll(serverPeer, TIMEOUT_MS);
        check(offer != null && offer.getKind() == 2, "shutdown pipe offer");
        long hostPipe = NativeBridge.acceptPipe(offer.getToken());
        long clientPipe = opening.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
        try {
            test.verify(clientPipe, hostPipe);
        } finally {
            NativeBridge.close(clientPipe);
            NativeBridge.close(hostPipe);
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
