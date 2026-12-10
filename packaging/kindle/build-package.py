#!/usr/bin/env python3
"""Build a deterministic KindleModding KPM v2 artifact from the release binaries."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
DEFAULT_BIN = HERE.parents[1] / "target" / "armv7-unknown-linux-musleabihf" / "release"
DEFAULT_OUT = HERE.parents[1] / "target" / "kindle-package"


def kindle_binary(path):
    data = path.read_bytes()
    if not data.startswith(b"\x7fELF\x01\x01\x01") or len(data) < 52:
        raise ValueError(f"{path} is not a little-endian ELF32 executable")
    kind, machine = struct.unpack_from("<HH", data, 16)
    header, _, flags = struct.unpack_from("<III", data, 28)
    size, count = struct.unpack_from("<HH", data, 42)
    if (
        kind not in (2, 3)
        or machine != 40
        or flags & 0xFF000600 != 0x05000400
        or size != 32
        or not count
        or header + size * count > len(data)
    ):
        raise ValueError(f"{path} is not an ARM EABI5 hard-float executable")
    for offset in range(header, header + size * count, size):
        segment, start, _, _, length = struct.unpack_from("<5I", data, offset)
        if segment == 3:  # PT_INTERP
            raise ValueError(f"{path} requires a dynamic loader")
        if segment == 2:  # PT_DYNAMIC (static PIE may include relocations)
            if start + length > len(data) or length % 8:
                raise ValueError(f"{path} has a malformed dynamic segment")
            for entry in range(start, start + length, 8):
                tag = struct.unpack_from("<I", data, entry)[0]
                if tag == 0:  # DT_NULL
                    break
                if tag == 1:  # DT_NEEDED
                    raise ValueError(f"{path} requires a shared library")
    return data


def build(bin_dir, output_dir):
    source = HERE / "package"
    manifest = (source / "manifest.json").read_bytes()
    metadata = json.loads(manifest)
    version = ".".join(map(str, metadata["version"]))
    platforms = "-".join(metadata["supported_platforms"])
    filename = f"{metadata['id']}_{version}_{platforms}.kpkg"
    contents = {"manifest.json": (manifest, 0o644)}
    for name in ("peer-connectiond", "peerctl"):
        contents[name] = (kindle_binary(bin_dir / name), 0o755)
    for name in ("install.sh", "launch.sh", "uninstall.sh", "peer-service.sh", "verify.sh"):
        script = (source / name).read_bytes()
        if b"\r" in script or not script.startswith(b"#!/bin/sh\n"):
            raise ValueError(f"{source / name} must be a /bin/sh script with LF newlines")
        contents[name] = (script, 0o755)

    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / filename
    with tempfile.NamedTemporaryFile(dir=output_dir, suffix=".kpkg.tmp", delete=False) as raw:
        temporary = Path(raw.name)
    try:
        with temporary.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=5) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                    for name, (data, mode) in sorted(contents.items()):
                        member = tarfile.TarInfo(name)
                        member.size = len(data)
                        member.mode = mode
                        archive.addfile(member, io.BytesIO(data))
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=DEFAULT_BIN, help="directory with both verified release ELFs")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUT)
    options = parser.parse_args()
    try:
        build(options.bin_dir, options.output_dir)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
