from contextlib import contextmanager
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import time


root = Path(sys.argv[1]).resolve()
marker = root / "ipc-events"
header = struct.Struct("!BBHIQQH")
generation = 0x1020304050607080
started, candidate, ready, mtu_changed, received, closed, stopped, failed, sent = range(0x81, 0x8a)


def trace():
    return marker.read_text().splitlines() if marker.exists() else []


def packet(kind, request, obj=0, data=b"", *, gen=generation, flags=0):
    return header.pack(1, kind, flags, request, gen, obj, len(data)) + data


def stream_frame(body):
    return struct.pack("!I", len(body)) + body


class Session:
    def __init__(self, process, sock, stream):
        self.process = process
        self.sock = sock
        self.stream = stream

    def send(self, kind, request, obj=0, data=b"", **kwargs):
        self.send_raw(packet(kind, request, obj, data, **kwargs))

    def send_raw(self, body, split=False):
        wire = stream_frame(body) if self.stream else body
        if split:
            for byte in wire:
                self.sock.sendall(bytes([byte]))
        else:
            self.sock.sendall(wire)

    def read_exact(self, size):
        data = b""
        while len(data) < size:
            part = self.sock.recv(size - len(data))
            assert part, trace()
            data += part
        return data

    def event(self, kind, request, obj=0, data=None):
        if self.stream:
            size = struct.unpack("!I", self.read_exact(4))[0]
            assert header.size <= size <= header.size + 1024, size
            body = self.read_exact(size)
        else:
            body = self.sock.recv(2048)
        assert len(body) >= header.size, (body, trace())
        content = body[header.size:]
        expected = (1, kind, 0, request, generation, obj, len(content))
        assert header.unpack_from(body) == expected, (header.unpack_from(body), expected, trace())
        assert data is None or content == data, (content, data, trace())
        return content

    def start(self, split=False, find=True):
        self.send_raw(packet(1, 1), split=split)
        self.event(started, 1, data=b"")
        if find:
            self.event(candidate, 1, 1, struct.pack("!h", -51) + b"\xca\xfe\x01")

    def connect(self, mtu):
        self.send(2, 2, 1)
        self.event(ready, 2, 1, struct.pack("!H", mtu))
        assert trace().index("scan-stop") < trace().index("connect"), trace()

    def stop(self, request, failure=None):
        self.send(5, request)
        self.sock.shutdown(socket.SHUT_WR)
        if failure is None:
            self.event(stopped, request, data=b"")
        else:
            self.event(failed, request, data=failure)
        assert "close" in trace(), trace()

    def finish(self, expected=0):
        stdout, stderr = self.process.communicate(timeout=8)
        assert self.process.returncode == expected and not stdout, (stdout, stderr, trace())


@contextmanager
def session(scenario="normal", *, stream=False, use_fd=False, mtu=23, variant="mock",
            library=None, timeout=8):
    marker.unlink(missing_ok=True)
    sock_type = socket.SOCK_STREAM if stream else socket.SOCK_SEQPACKET
    parent, child = socket.socketpair(socket.AF_UNIX, sock_type)
    parent.settimeout(timeout)
    child_fd = child.fileno()
    env = dict(os.environ, MOCK_ACE_SCENARIO=scenario,
               MOCK_ACE_MARKER=str(marker), MOCK_ACE_MTU=str(mtu))
    args = [root / variant, "--mode", "ipc", "--ipc-fd", str(child_fd if use_fd else 0),
            "--lib", library if library is not None else root / f"{variant}.so"]
    with child:
        process = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   stdin=None if use_fd else child, pass_fds=(child_fd,) if use_fd else ())
    with parent, process:
        try:
            yield Session(process, parent, stream)
        finally:
            if process.poll() is None:
                process.kill()


def assert_order(*items):
    events = trace()
    assert all(events.count(item) == 1 for item in items), events
    assert [events.index(item) for item in items] == sorted(events.index(item) for item in items), events


def owns_scan_cleanup():
    assert_order("scan-stop", "beacon-deregister", "ble-deregister", "close", "unloaded")


def owns_link_cleanup():
    assert_order("unsubscribe", "disconnect", "gatt-deregister", "beacon-deregister",
                 "ble-deregister", "close", "unloaded")


def wait_for(marker_name):
    deadline = time.monotonic() + 2
    while marker_name not in trace() and time.monotonic() < deadline:
        time.sleep(0.005)
    assert marker_name in trace(), trace()


for version in ("d1", "d2", "d3", "d4"):
    with session(f"ipc-{version}") as conn:
        hint = bytes.fromhex(version + {"d3": "9e", "d4": "5c"}.get(version, "1f") + "81734ab2107c55e9")
        conn.send(6, 1)
        conn.event(started, 1, data=b"")
        conn.event(candidate, 1, 1, struct.pack("!h", -51) + hint)
        conn.send(2, 2, 1, hint)
        conn.event(ready, 2, 1)
        conn.send(4, 3, 1)
        conn.event(closed, 3, 1, b"")
        conn.stop(4)
        conn.finish()
        assert_order("scan-stop", "connect", "discover", "subscribe")
        owns_link_cleanup()
    print(f"ipc: {version.upper()} exact UUID discovery, lookup, subscription and confirmed stop")

for stream in (False, True):
    mtu = 247 if stream else 23
    with session(stream=stream, use_fd=stream, mtu=mtu) as conn:
        assert not trace(), trace()
        conn.start(split=stream)
        conn.connect(mtu)
        for rid, raw in ((3, b"\x00"), (4, bytes(range(mtu - 3)))):
            conn.send(3, rid, 1, raw)
            conn.event(received, 0, 1, raw)
            conn.event(sent, rid, 1, b"")
        conn.send(4, 5, 1)
        conn.event(closed, 5, 1, b"")
        conn.stop(6)
        conn.finish()
        assert trace().count("ipc-write") == 2, trace()
        assert_order("connect", "conn-param", "discover", "request-mtu", "subscribe")
        owns_scan_cleanup()
        owns_link_cleanup()
    print(f"ipc: {('stream' if stream else 'seqpacket')} raw ATT round trip and confirmed Stop")

with session(stream=True) as conn:
    conn.sock.sendall(stream_frame(packet(1, 1)) + stream_frame(packet(5, 2)))
    conn.sock.shutdown(socket.SHUT_WR)
    conn.event(stopped, 2, data=b"")
    conn.finish()
    assert not trace(), trace()

with session("delayed") as conn:
    conn.send(1, 1)
    wait_for("ble-register")
    conn.stop(2)
    conn.finish()
    assert "ble-deregister" in trace() and "scan-start" not in trace(), trace()

for terminator in ("stop", "eof", "sigterm"):
    with session("scan-other") as conn:
        conn.start(find=False)
        if terminator == "stop":
            conn.stop(2)
        elif terminator == "eof":
            conn.sock.close()
        else:
            conn.process.send_signal(signal.SIGTERM)
        conn.finish(int(terminator == "sigterm"))
        owns_scan_cleanup()
        assert "connect" not in trace(), trace()
    print(f"ipc: {terminator} during scan")

with session("scan-stop-fail") as conn:
    conn.start()
    conn.stop(2, failure=b"\x05")
    conn.finish(1)
    owns_scan_cleanup()

with session("scan-stop-fail") as conn:
    conn.start()
    conn.send(2, 2, 1)
    conn.event(failed, 2, data=b"\x05")
    conn.finish(1)
    assert "connect" not in trace(), trace()
    owns_scan_cleanup()

with session("scan-overflow") as conn:
    conn.send(1, 1)
    conn.event(failed, 1, data=b"\x04")
    conn.finish(1)
    owns_scan_cleanup()

with session("connect-status10-transient") as conn:
    conn.start()
    conn.connect(23)
    conn.stop(3)
    conn.finish()
    attempts = [entry for entry in trace() if entry.startswith("connect")]
    assert attempts == ["connect", "connect-failure", "connect"], trace()
    assert_order("scan-stop", "connect-failure", "conn-param", "discover", "subscribe")
    owns_link_cleanup()
print("ipc: retried status 10/state 3 and reached LinkReady")

for scenario, attempts, timeout in (
    ("gatt-register-fail", 0, 8),
    ("connect-inline-sync-fail", 1, 8),
    ("connect-null-handle", 1, 8),
    ("connect-status10-exhausted", 3, 8),
    ("connect-missing", 1, 22),
    ("discover-fail", 1, 8),
    ("missing-service", 1, 8),
    ("mtu-missing", 1, 8),
    ("cccd-fail", 1, 8),
    ("ipc-subscribe-link-lost", 1, 8),
    ("clone-fail", 1, 8),
    ("db-zero-count", 1, 8),
    ("db-null", 1, 8),
    ("db-service-type", 1, 8),
    ("db-control-order", 1, 8),
    ("db-cycle", 1, 8),
    ("db-included-list", 1, 8),
    ("db-chars-short", 1, 8),
    ("db-descs-long", 1, 8),
    ("db-cccd-flag-missing", 1, 8),
):
    with session(scenario, timeout=timeout) as conn:
        conn.start()
        conn.send(2, 2, 1)
        conn.event(failed, 2, data=b"\x05")
        conn.finish(1)
        assert trace().count("connect") == attempts, trace()
        owns_scan_cleanup()
        if attempts:
            assert_order("gatt-register", "gatt-deregister", "close")
        if scenario == "connect-status10-exhausted":
            assert trace().count("connect-failure") == 3, trace()
        if scenario == "ipc-subscribe-link-lost":
            assert_order("subscribe", "link-lost", "cleanup-service", "gatt-deregister")
            assert "disconnect" not in trace(), trace()
    print(f"ipc: {scenario} returned Failed for Connect and cleaned up")

for terminator in ("stop", "eof"):
    with session("connect-status10-exhausted") as conn:
        conn.start()
        conn.send(2, 2, 1)
        wait_for("connect-failure")
        if terminator == "stop":
            conn.stop(3)
        else:
            conn.sock.close()
        conn.finish()
        assert trace().count("connect") == 1, trace()
        assert_order("gatt-register", "connect", "gatt-deregister", "close")
        owns_scan_cleanup()
    print(f"ipc: {terminator} during connect retry backoff")

for terminator in ("stop", "disconnect"):
    with session("unsubscribe-callback-fail") as conn:
        conn.start()
        conn.connect(23)
        if terminator == "stop":
            conn.stop(3, failure=b"\x05")
        else:
            conn.send(4, 3, 1)
            conn.event(failed, 3, data=b"\x05")
        conn.finish(1)
        owns_link_cleanup()
    print(f"ipc: cleanup failure reported for {terminator} request")

for terminator in ("stop", "eof", "sigterm"):
    with session("ipc-write-timeout") as conn:
        conn.start()
        conn.connect(23)
        conn.send(3, 3, 1, b"pending write")
        wait_for("ipc-write")
        if terminator == "stop":
            conn.stop(4)
        elif terminator == "eof":
            conn.sock.close()
        else:
            conn.process.send_signal(signal.SIGTERM)
        conn.finish(int(terminator == "sigterm"))
        owns_link_cleanup()
    print(f"ipc: {terminator} while awaiting write callback")

for scenario in ("ipc-notify-overflow", "ipc-byte-overflow"):
    with session(scenario, mtu=247) as conn:
        conn.start()
        conn.connect(247)
        conn.send(3, 3, 1, b"x")
        conn.event(failed, 3, data=b"\x04")
        conn.finish(1)
        owns_link_cleanup()

with session("ipc-mtu-change") as conn:
    conn.start()
    conn.connect(23)
    conn.send(3, 3, 1, b"x")
    conn.event(mtu_changed, 0, 1, struct.pack("!H", 64))
    conn.event(received, 0, 1, b"x")
    conn.event(sent, 3, 1, b"")
    conn.stop(4)
    conn.finish()
    owns_link_cleanup()

with session("ipc-link-lost") as conn:
    conn.start()
    conn.connect(23)
    conn.send(3, 3, 1, b"x")
    conn.event(closed, 0, 1, b"")
    # The parent may already have sent Disconnect when the unsolicited close arrives.
    conn.send(4, 4, 1)
    conn.stop(5)
    conn.finish()
    assert_order("ipc-write", "link-lost", "cleanup-service", "gatt-deregister", "close")
    assert "unsubscribe" not in trace() and "disconnect" not in trace(), trace()

for stale, request in ((True, 0), (False, 2)):
    with session() as conn:
        conn.start()
        conn.send(2, 2, 1 if stale else 99, gen=generation + int(stale))
        conn.event(failed, request, data=b"\x01")
        conn.finish(1)
        owns_scan_cleanup()
        assert "connect" not in trace(), trace()

with session() as conn:
    conn.start()
    conn.connect(23)
    conn.send(3, 3, 1, bytes(21))
    conn.event(failed, 3, data=b"\x01")
    conn.finish(1)
    assert "ipc-write" not in trace(), trace()
    owns_link_cleanup()

with session("ipc-write-timeout") as conn:
    conn.start()
    conn.connect(23)
    conn.send(3, 3, 1, b"first")
    conn.send(3, 4, 1, b"overlapping")
    conn.event(failed, 4, data=b"\x01")
    conn.finish(1)
    assert trace().count("ipc-write") <= 1, trace()
    owns_link_cleanup()

for stream in (False, True):
    with session(stream=stream) as conn:
        conn.send_raw(bytes(2048))
        conn.finish(1)
        assert not trace(), trace()

with session() as conn:
    conn.send(1, 1, flags=1)
    conn.finish(1)
    assert not trace(), trace()

with session("radio-off") as conn:
    conn.send(1, 1)
    conn.event(failed, 1, data=b"\x03")
    conn.finish(1)
    assert trace() == ["loaded", "open", "radio", "close", "unloaded"], trace()

for variant in ("priority-missing", "priority-data", "dependency"):
    with session(variant=variant) as conn:
        conn.send(1, 1)
        conn.event(failed, 1, data=b"\x03")
        conn.finish(1)
        assert trace() == ["loaded", "unloaded"], trace()

library = root / "mock.so"
symlink = root / 'stock alias "test".so'
symlink.symlink_to(library)
with session(library=symlink) as conn:
    conn.start()
    conn.stop(2)
    conn.finish()
    owns_scan_cleanup()

tampered = root / "tampered.so"
tampered.write_bytes(library.read_bytes() + b"\0")
fifo = root / "pipe.so"
os.mkfifo(fifo)
for library, failure in ((tampered, b"\x02"), (fifo, b"\x03")):
    with session(library=library) as conn:
        conn.send(1, 1)
        conn.event(failed, 1, data=failure)
        conn.finish(1)
        assert not trace(), trace()

for args in (["--ipc-fd", "0"], ["--ipc-fd", "1"], ["--ipc-fd", "999999"],
             ["--ipc-fd", "0", "--lib", str(root / "mock.so")]):
    result = subprocess.run([root / "production", "--mode", "ipc", *args],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=2)
    assert result.returncode == 1 and not result.stdout, result

print("ipc: MTU, overflow, stale generation, invalid frames, library pin and descriptor checks")
