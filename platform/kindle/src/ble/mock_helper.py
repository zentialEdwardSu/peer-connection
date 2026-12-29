import os
from pathlib import Path
import select
import socket
import struct
import sys
import time
import traceback


here = Path(__file__).parent
sys.excepthook = lambda *args: (here / "error").write_text("".join(traceback.format_exception(*args)))
assert sys.argv[1:] == ["--mode", "ipc", "--ipc-fd", "0"]
assert not set(os.environ) - {"LC_CTYPE"}
endpoint = socket.socket(fileno=0)
stream = endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
assert endpoint.getsockname() == ""
assert endpoint.getpeername() == ""
(here / "pid.tmp").write_text(str(os.getpid()))
(here / "pid.tmp").rename(here / "pid")
header = struct.Struct(">BBHIQQH")


def read_exact(length):
    data = b""
    while len(data) < length:
        chunk = endpoint.recv(length - len(data))
        if not chunk:
            raise EOFError()
        data += chunk
    return data


def receive():
    if stream:
        frame = read_exact(struct.unpack(">I", read_exact(4))[0])
    else:
        frame = endpoint.recv(1050)
        if not frame:
            raise EOFError()
    version, kind, flags, req, gen, obj, length = header.unpack_from(frame)
    payload = frame[header.size :]
    assert version == 1 and flags == 0 and len(payload) == length
    return kind, req, gen, obj, payload


def emit(kind, req, gen, obj=0, payload=b""):
    frame = header.pack(1, kind, 0, req, gen, obj, len(payload)) + payload
    if stream:
        prefix = struct.pack(">I", len(frame))
        endpoint.sendall(prefix[:2])
        endpoint.sendall(prefix[2:] + frame[:3])
        endpoint.sendall(frame[3:])
    else:
        assert endpoint.send(frame) == len(frame)


def main():
    if SCENARIO == "exit-with-unread-start":
        assert select.select([endpoint], [], [], 2)[0]
        return
    kind, req, gen, obj, body = receive()
    dynamic = SCENARIO in ("d1", "d2", "d3", "d4", "round-ended")
    assert (kind, req, obj, body) == (6 if dynamic else 1, 1, 0, b"")
    emit(0xff, 0, gen - 1)
    emit(0x81, req, gen)
    version = SCENARIO if SCENARIO in ("d2", "d3", "d4") else "d1"
    hint = bytes.fromhex(version + {"d3": "9e", "d4": "5c"}.get(version, "1f") + "81734ab2107c55e9")
    if SCENARIO == "round-ended":
        emit(0x8a, req, gen)
    elif dynamic:
        old = bytes.fromhex(version + ("9e" if version == "d3" else "1e") + "11223344aabbccdd")
        emit(0x82, req, gen, 12, struct.pack(">h", -70) + old)
        emit(0x82, req, gen, 12, struct.pack(">h", -51) + hint)
    else:
        emit(0x82, req, gen, 12, struct.pack(">h", -51) + b"\x01\x02")
    if SCENARIO == "failure-wins-write":
        while not (here / "trigger").is_file():
            time.sleep(0.005)
        endpoint.shutdown(socket.SHUT_RD)
        emit(0x88, 0, gen, payload=b"\x03")
        (here / "terminal-packet").touch()
        return
    last = req
    while True:
        kind, req, message_gen, obj, body = receive()
        assert req == last + 1 and message_gen == gen
        last = req
        if kind == 2:
            assert obj == 12 and body == (hint if dynamic else b"")
            if SCENARIO in ("failed-connect", "failed-connect-eof"):
                emit(0x88, req, gen, payload=struct.pack(">BBiIB", 5, 2, 10, 3, 2))
                if SCENARIO == "failed-connect":
                    assert endpoint.recv(1) == b""
                return
            emit(0x83, req, gen, 42, struct.pack(">H6I", 247, 1, 2, 3, 4, 5, 6))
        elif kind == 3:
            assert obj == 42 and body == b"value"
            if SCENARIO in ("failed-write", "dead-write"):
                (here / "blocked").touch()
                while not (here / "exit").is_file():
                    time.sleep(0.005)
                if SCENARIO == "failed-write":
                    emit(0x88, req, gen, 42, b"\x02")
                    return
                os._exit(7)
            if SCENARIO == "blocked":
                (here / "blocked").touch()
                continue
            if SCENARIO == "wrong-write":
                emit(0x89, req + 1, gen, 42)
                continue
            emit(0x89, req, gen, 42)
            if SCENARIO == "overflow":
                time.sleep(0.050)
                for _ in range(35):
                    emit(0x85, 0, gen, 42, bytes(244))
            else:
                emit(0x84, 0, gen, 42, struct.pack(">H", 185))
                emit(0x85, 0, gen, 42, b"response")
        elif kind == 4:
            assert obj == 42 and not body
            emit(0x86, req, gen, 42)
        elif kind == 5:
            assert obj == 0 and not body
            if SCENARIO == "hung":
                time.sleep(30)
            emit(0x87, req, gen)
            return
        else:
            raise AssertionError(kind)


try:
    main()
except (BrokenPipeError, EOFError):
    assert SCENARIO in ("wrong-write", "overflow")
