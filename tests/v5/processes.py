"""Exercise two production daemons and fresh peerctl processes on one host (stdlib only)."""

import argparse
import base64
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time


def until(check, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.08)
    raise AssertionError("timed out waiting for daemon state")


class Device:
    def __init__(self, directory, binaries, kindle):
        self.kindle = kindle
        self.directory = directory
        self.binaries = binaries
        self.process = None
        self.logs = []
        self.output = bytearray()

    def command(self, *args, data=b"", expect=True, raw=False):
        result = subprocess.run(
            [self.binaries / "peerctl", "--state-dir", self.directory, *args],
            input=data, capture_output=True, timeout=35, check=False,
        )
        self.output.extend(result.stderr)
        if not raw:
            self.output.extend(result.stdout)
        if not expect:
            assert result.returncode != 0, "forbidden CLI action succeeded"
            return
        # Errors are identified by subcommand, without echoing confidential input.
        if result.returncode:
            raise AssertionError(f"peerctl {args[0]} exited {result.returncode}")
        if raw:
            return result.stdout
        return json.loads(result.stdout) if result.stdout.strip() else None

    def start(self, tcp="127.0.0.1:0", *, tcp_only=False):
        log = self.directory.parent / f"{self.directory.name}-{len(self.logs)}.log"
        self.logs.append(log)
        with log.open("wb") as stream:
            self.process = subprocess.Popen(
                [self.binaries / "peer-connectiond", "--state-dir", self.directory,
                 *(["--profile", "kindle"] if self.kindle else []),
                 *(["--tcp-only"] if tcp_only else []),
                 "--tcp-listen", tcp, "--discovery-listen", "127.0.0.1:0"],
                stdout=stream, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            )

        def ready():
            assert self.process.poll() is None, "daemon exited during startup"
            try:
                return self.command("status")
            except AssertionError:
                return None

        return until(ready)

    def stop(self):
        self.command("shutdown")
        assert self.process.wait(timeout=20) == 0, "daemon failed graceful shutdown"
        self.process = None

    def cleanup(self):
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)

    def check_redaction(self, secrets):
        logs = bytes(self.output) + b"".join(path.read_bytes() for path in self.logs)
        for secret in secrets:
            assert secret not in logs, "confidential value appeared in CLI or daemon diagnostics"


def unauthenticated(device):
    ipc = device.directory / ".peer-ipc"
    credential = (ipc / "read.credential").read_bytes()
    if os.name == "nt":
        assert len(credential) == 34
        client = socket.create_connection(("127.0.0.1", int.from_bytes(credential[:2], "big")), 5)
    else:
        assert len(credential) == 32
        assert (ipc / "socket").stat().st_mode & 0o077 == 0
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(5)
        client.connect(str(ipc / "socket"))
    with client:
        client.settimeout(5)
        client.sendall(b"PCIP" + struct.pack(">HB", 1, 1) + os.urandom(32))
        challenge = b""
        while len(challenge) < 64:
            piece = client.recv(64 - len(challenge))
            assert piece, "listener did not challenge a fresh client"
            challenge += piece
        client.sendall(bytes(32))  # No credential proof.
        client.shutdown(socket.SHUT_WR)
        try:
            assert client.recv(1) == b"", "unauthenticated IPC returned application data"
        except ConnectionResetError:
            pass
    return [p.read_bytes()[-32:] for p in ipc.glob("*.credential")]


def sessions(device, identity):
    return [item for item in device.command("status")["sessions"] if item["peer_id"] == identity]


def active(device, identity):
    return bool(sessions(device, identity))


def run(binaries, tcp_only, kindle):
    with tempfile.TemporaryDirectory(prefix="pcv5-") as tmp, contextlib.ExitStack() as cleanup:
        root = Path(tmp)
        alice, bob = [Device(root / name, binaries, kindle) for name in ("a", "b")]
        for device in (alice, bob):
            cleanup.callback(device.cleanup)
        a = alice.start()
        b = bob.start()
        a_id, b_id = a["peer_id"], b["peer_id"]
        assert a_id != b_id
        for command in ("probe", "status", "diagnostics"):
            platform = alice.command(command)["platform"]
            assert platform["profile"] == ("kindle" if kindle else "default")
            if platform["os"] == "linux":
                assert platform["memory_kib"]["rss"] > 0
                assert any(i["loopback"] for i in platform["hardware"]["interfaces"])
                assert platform["hardware"]["kindle"]["wifi"]["wlan0_protected"]
        assert bool(alice.command("probe")["quic"]) != tcp_only
        assert not a["sessions"] and not b["sessions"]
        tokens = unauthenticated(alice) + unauthenticated(bob)
        discovery = alice.command("discover", b["discovery"])
        assert b["tcp"] in [item["endpoint"] for item in discovery["candidates"]]
        # Store the confidential handoff in a daemon-created private directory.
        invitation = bob.directory / "invitation.json"
        bob.command("invite", "--output", str(invitation))
        secret = json.loads(invitation.read_bytes())
        code = secret["code"].encode("ascii")
        assert len(code) == 6 and code.isdigit() and secret["peer_id"] == b_id
        assert alice.command("pair", b["tcp"], data=code + b"\n")["peer_id"] == b_id
        until(lambda: active(bob, a_id))
        assert [item["carrier"] for item in sessions(bob, a_id)] == ["tcp"]
        # The ordinary command reuses the inbound paired TCP session on Bob.
        assert bob.command("connect", a_id)["peer_id"] == a_id
        assert [item["carrier"] for item in sessions(alice, b_id)] == ["tcp"]
        until(lambda: any(p["peer_id"] == a_id for p in bob.command("status")["known_peers"]))
        alice.command("disconnect", b_id)
        until(lambda: not active(bob, a_id))
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: alice.command("connect", b_id), range(4)))
        assert all(result["peer_id"] == b_id for result in results)
        until(lambda: active(bob, a_id))
        carrier = "tcp" if tcp_only else "quic"
        for device, peer in ((alice, b_id), (bob, a_id)):
            assert [item["carrier"] for item in sessions(device, peer)] == [carrier]
        if tcp_only:
            alice.command("direct", b_id, expect=False)
        else:
            assert alice.command("direct", b_id)["carrier"] == "quic"
            for device, peer in ((alice, b_id), (bob, a_id)):
                [session] = sessions(device, peer)
                assert session["carrier"] == "quic"
                udp = session["quic"]
                assert udp["backend"] in ("native", "plain") and udp["mtu"] >= 1200
                assert udp["receive_buffer"]["effective"] > 0 and udp["send_buffer"]["effective"] > 0

        # Overlap four independent CLI/IPC/pipe lifetimes in both directions.
        payloads = [b"wp4-private-pipe-body\x00" + n.to_bytes(1, "big") + os.urandom(49152)
                    for n in range(4)]
        def exchange(i):
            source, target = (alice, b_id) if i % 2 == 0 else (bob, a_id)
            assert source.command("pipe", target, "echo", data=payloads[i], raw=True) == payloads[i]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(exchange, range(4)))
        alice.command("pipe", b_id, "unknown-private-service", data=b"denied", expect=False)
        for device in (alice, bob):
            assert device.command("diagnostics")
            device.stop()
        # The dialer remembers the previously authenticated endpoint; restore its port.
        a2 = alice.start()
        # Keep the peer's pin and address while removing its UDP listener.
        b2 = bob.start(b["tcp"], tcp_only=True)
        assert a2["peer_id"] == a_id and b2["peer_id"] == b_id
        assert not a2["sessions"] and not b2["sessions"]
        assert alice.command("connect", b_id)["peer_id"] == b_id
        until(lambda: active(bob, a_id))
        for device, peer in ((alice, b_id), (bob, a_id)):
            assert [item["carrier"] for item in sessions(device, peer)] == ["tcp"]
        assert bob.command("pipe", a_id, "echo", data=b"after-restart", raw=True) == b"after-restart"
        # Alice restarted on a new listener. Wait for the asynchronous address
        # announcement, then have Bob dial it after dropping the old session.
        until(lambda: any(p["peer_id"] == a_id and p["endpoint"] == a2["tcp"]
                          for p in bob.command("status")["known_peers"]))
        bob.command("disconnect", a_id)
        until(lambda: not active(alice, b_id))
        assert bob.command("connect", a_id)["peer_id"] == a_id
        until(lambda: active(alice, b_id))
        assert alice.command("pipe", b_id, "echo", data=b"reverse-dial", raw=True) == b"reverse-dial"
        alice.command("unpair", b_id)
        until(lambda: not active(bob, a_id))
        alice.command("connect", b_id, expect=False)
        for device in (alice, bob):
            device.command("diagnostics")
            device.stop()
        # Match encoded or raw credentials as well as the short code and business marker.
        secrets = [code, b"wp4-private-pipe-body", b"unknown-private-service"]
        for token in tokens:
            secrets += [token, token.hex().encode(), base64.b64encode(token)]
        for device in (alice, bob):
            device.check_redaction(secrets)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--tcp-only", action="store_true")
    parser.add_argument("--profile-kindle", action="store_true")
    args = parser.parse_args()
    run(args.bin_dir.resolve(), args.tcp_only, args.profile_kindle)
    print("Two-daemon peerctl acceptance passed.")
