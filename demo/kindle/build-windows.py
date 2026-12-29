"""Build the Kindle package from Windows. Requires LLVM, Zig 0.15.2 and GNU readelf."""
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parents[2]
    demo = root / "demo"
    kindle = demo / "kindle"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kfx", type=Path, default=root.parent / "KS_share" / "kfxlib")
    parser.add_argument("--share", type=Path, help="directory containing floating.c and build.py")
    parser.add_argument("--jxr", type=Path, help="directory containing mercury-jxr and licenses")
    parser.add_argument("--zig", default=os.environ.get("ZIG", "zig"))
    parser.add_argument("--out", type=Path, default=demo / "target" / "mercury")
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    target = "armv7-unknown-linux-musleabihf"
    stage = args.out.resolve()
    stage.mkdir(parents=True, exist_ok=True)
    # Resolve relative paths before subprocesses change into the demo directory.
    zig = str(Path(shutil.which(args.zig) or args.zig).resolve())
    env = dict(os.environ, CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER="rust-lld",
               CC_armv7_unknown_linux_musleabihf="clang", AR_armv7_unknown_linux_musleabihf="llvm-ar",
               ZIG_GLOBAL_CACHE_DIR=str(stage / "zig-global"), ZIG_LOCAL_CACHE_DIR=str(stage / "zig-local"))
    env["CARGO_TARGET_DIR"] = str(demo / "target")

    def run(*cmd):
        subprocess.run(cmd, cwd=demo, env=env, check=True)

    cargo = ["cargo", "+nightly", "build", "--release", "--locked", "--target", target]
    if args.offline:
        cargo.append("--offline")
    run(*cargo, "-p", "peer-demo-kindle")
    run(*cargo, "--manifest-path", args.kfx.resolve() / "Cargo.toml")
    for binary in ("peer-demo-kindle", "mercury-kfx"):
        shutil.copyfile(demo / "target" / target / "release" / binary, stage / binary)
    jxr = args.jxr or args.kfx.resolve().parent / "jxr"
    for name in ("mercury-jxr", "LICENSE.jxrlib", "LICENSE.musl", "LICENSE.zig"):
        shutil.copyfile(jxr / name, stage / name)
    native = root / "native" / "kindle"
    obj = stage / "library_hash.o"
    run(zig, "build-obj", native / "library_hash.zig", "-target", "thumb-linux-gnueabihf.2.35",
        "-mcpu", "cortex_a7", "-lc", "-O", "ReleaseSmall", "-fPIC", f"-femit-bin={obj}")
    cc = [zig, "cc", "-target", "arm-linux-gnueabihf.2.35", "-mcpu=cortex_a7",
          "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-g0",
          "-Wl,--strip-debug,-z,relro,-z,now"]
    run(*cc, *(native / name for name in ("helper.c", "beacon.c", "ace_runtime.c", "gatt.c", "ipc.c")),
        obj, "-ldl", "-o", stage / "peer-kindle-ble-helper")
    run(*cc, kindle / "ui-gtk" / "main.c", "-ldl", "-o", stage / "peer-demo-kindle-ui")
    share = args.share.resolve() if args.share else args.kfx.resolve().parent
    run(sys.executable, share / "build.py", "floating", "--output", stage / "ks-share")
    run(sys.executable, kindle / "package" / "build-package.py", "--bin-dir", stage, "--output-dir", stage)


if __name__ == "__main__":
    main()
