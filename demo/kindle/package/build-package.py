#!/usr/bin/env python3
"""Verify the staged Kindle executables and build a deterministic flat KPM archive."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
DEFAULT_STAGE = HERE.parents[2] / "target" / "demo" / "kindle"
SCRIPTS = ("install.sh", "launch.sh", "uninstall.sh", "verify.sh", "layout.sh")
BINARIES = ("peer-demo-kindle", "peer-demo-kindle-ui", "peer-kindle-ble-helper")


def readelf(path, *options):
    return subprocess.run(
        ["readelf", *options, path], capture_output=True, text=True,
        encoding="utf-8", check=True, env={"PATH": os.environ["PATH"], "LC_ALL": "C"},
    ).stdout


def verify_elf(path, static):
    header = readelf(path, "-hW")
    attrs = readelf(path, "-AW")
    segments = readelf(path, "-lW")
    dynamic = readelf(path, "-dW")
    if "ELF32" not in header or "hard-float ABI" not in header or not re.search(r"Machine:\s+ARM\s*$", header, re.M):
        raise ValueError(f"{path.name} is not ARM32 hard-float")
    if not re.search(r"Tag_CPU_arch:\s+v7\s*$", attrs, re.M):
        raise ValueError(f"{path.name} is not ARMv7")
    needed = set(re.findall(r"\(NEEDED\).*\[([^]]+)\]", dynamic))
    if static:
        if "INTERP" in segments or needed:
            raise ValueError(f"{path.name} is not fully static")
        print(f"{path.name}: static ARMv7 hard-float, no interpreter or NEEDED")
    else:
        if "[Requesting program interpreter: /lib/ld-linux-armhf.so.3]" not in segments:
            raise ValueError(f"{path.name} has an unexpected interpreter")
        if not needed or needed - {"libc.so.6", "libdl.so.2", "libpthread.so.0", "libm.so.6"}:
            raise ValueError(f"{path.name} has unexpected dependencies: {sorted(needed)}")
        if "(RPATH)" in dynamic or "(RUNPATH)" in dynamic:
            raise ValueError(f"{path.name} depends on a development library path")
        versions = {tuple(map(int, version.split("."))) for version in re.findall(r"GLIBC_(\d+(?:\.\d+)+)", readelf(path, "-VW"))}
        if not versions or max(versions) > (2, 34):
            raise ValueError(f"{path.name} needs GLIBC beyond 2.34")
        newest = ".".join(map(str, max(versions)))
        print(f"{path.name}: dynamic ARMv7 hard-float, GLIBC <= {newest}; NEEDED {', '.join(sorted(needed))}")
    return path.read_bytes()


def build(bin_dir, output_dir):
    manifest = (HERE / "manifest.json").read_bytes()
    config = json.loads(manifest)
    version = ".".join(map(str, config["version"]))
    platform = "-".join(config["supported_platforms"])
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / f"{config['id']}_{version}_{platform}.kpkg"
    payload = {"manifest.json": (manifest, 0o644)}
    for filename in BINARIES:
        payload[filename] = (verify_elf(bin_dir / filename, filename == BINARIES[0]), 0o755)
    for filename in SCRIPTS:
        path = HERE / filename
        data = path.read_bytes()
        if b"\r" in data or not data.startswith(b"#!/bin/sh\n"):
            raise ValueError(f"{path} must use /bin/sh and LF newlines")
        payload[filename] = (data, 0o755)
    with tempfile.NamedTemporaryFile(dir=output_dir, suffix=".pkg.tmp", delete=False) as raw:
        tmp = Path(raw.name)
        try:
            with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                    for filename, (data, mode) in sorted(payload.items()):
                        member = tarfile.TarInfo(filename)
                        member.mtime = 0
                        member.mode = mode
                        member.size = len(data)
                        archive.addfile(member, io.BytesIO(data))
            raw.close()
            tmp.replace(output)
        finally:
            tmp.unlink(missing_ok=True)
    print(f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {output}")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=DEFAULT_STAGE)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_STAGE)
    parser.add_argument("--verify-agent", action="store_true", help="verify agent and helper before UI is staged")
    options = parser.parse_args()
    try:
        if options.verify_agent:
            for filename in (BINARIES[0], BINARIES[2]):
                verify_elf(options.bin_dir / filename, filename == BINARIES[0])
        else:
            build(options.bin_dir, options.output_dir)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
