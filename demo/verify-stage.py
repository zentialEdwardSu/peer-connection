"""Check the offline delivery set without installing or launching any client."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import tarfile
from zipfile import ZipFile

DEMO = Path(__file__).resolve().parent
ROOT = DEMO.parent
STAGE = DEMO / "target"
WINDOWS = ("Mercury.exe", "peer_connection_windows.dll", "vcruntime140.dll")
KINDLE = ("peer-demo-kindle", "peer-demo-kindle-ui", "peer-kindle-ble-helper", "mercury-kfx", "mercury-jxr", "ks-share")
LICENSES = ("LICENSE.jxrlib", "LICENSE.musl", "LICENSE.zig")
ARCHIVE = "peer-transfer-demo_1.0.1_kindlehf.kpkg"
SCRIPTS = ("install.sh", "uninstall.sh", "launch.sh", "verify.sh", "layout.sh")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def windows(package, bluetooth=False):
    folder = package.with_suffix("")
    with ZipFile(package) as z:
        expected = [*WINDOWS, "README.md", "Install.ps1", "SHA256SUMS.txt"]
        require(z.testzip() is None and sorted(z.namelist()) == sorted(expected), "Windows ZIP")
        for name in expected:
            require(z.read(name) == (folder / name).read_bytes(), name)
        rows = z.read("SHA256SUMS.txt").decode("utf-8-sig").splitlines()
        for row in filter(str.strip, rows):
            digest, name = row.split()
            require(sha256(z.read(name)).hexdigest() == digest.lower(), name)
    for name in WINDOWS:
        data = (folder / name).read_bytes()
        pe = struct.unpack_from("<I", data, 60)[0]
        require(data[:2] == b"MZ" and data[pe:pe+6] == b"PE\0\0\x64\x86", name)
        flags = struct.unpack_from("<H", data, pe + 22)[0]
        require(bool(flags & 0x2000) == name.endswith(".dll"), name)
        if name.endswith(".exe"):
            require(WINDOWS[1].encode() in data, "Windows client expects a different DLL")
            if bluetooth:
                require(b"--pairing" in data and b"application" in data, "Windows Bluetooth pairing selector")
    sdk = STAGE / "mercury-native/win32-x86-64" / WINDOWS[1]
    require((folder / WINDOWS[1]).read_bytes() == sdk.read_bytes(), "Windows DLL differs from SDK")


def android(packages, bluetooth):
    sdk = ROOT / "bindings/android/build/outputs/aar/peer-android-release.aar"
    with ZipFile(sdk) as aar:
        require(b'package="io.peerconnection.android"' in aar.read("AndroidManifest.xml"),
                "unexpected Android SDK namespace")
        with ZipFile(BytesIO(aar.read("classes.jar"))) as classes:
            require("io/peerconnection/android/NativeBridge.class" in classes.namelist(),
                    "missing Android JNI bridge")
            if bluetooth:
                for name in ("NativeClassicInquiry", "AndroidLinkSelection", "AndroidSessionOptions",
                             "AndroidNearbyBluetooth", "AndroidBluetoothPairingMode"):
                    require(f"io/peerconnection/android/{name}.class" in classes.namelist(), name)
                policy = classes.read("io/peerconnection/android/AndroidBluetoothPairingMode.class")
                for identifier in (b"SYSTEM", b"APPLICATION", b"c3a52106-0991-40d1-9e4c-0c049e7c7d35"):
                    require(identifier in policy, "Android Bluetooth pairing selector")
            excluded = ("AndroidBleBootstrapDiagnostic", "AndroidBleLanHandoff", "BleHandoffBridge",
                        "AndroidBleEchoDiagnostic", "AndroidWifiDirectExperiment")
            for item in classes.namelist():
                require(not Path(item).name.startswith(excluded), f"diagnostic class in release AAR {item}")
        libraries = {
            f"lib/{abi}/libpeer_platform_android.so": aar.read(f"jni/{abi}/libpeer_platform_android.so")
            for abi in ("arm64-v8a", "x86_64")
        }
        for path, data in libraries.items():
            if bluetooth:
                for method in (b"publishClassic", b"connectClassicPinned", b"peerCandidates", b"upgradePeer"):
                    require(b"NativeBridge_" + method in data, f"missing {method} in {path}")
            for method in (b"bleEchoRound", b"bleEchoPeripheral", b"bleBootstrapPeripheral", b"bleBootstrapCentral"):
                require(b"NativeBridge_" + method not in data, f"diagnostic JNI export in {path}")
        for name in packages:
            with ZipFile(STAGE / name) as apk:
                require(apk.testzip() is None, f"CRC error in {name}")
                require("AndroidManifest.xml" in apk.namelist(), name)
                manifest = apk.read("AndroidManifest.xml")
                require(any("io.peerconnection.transferdemo".encode(encoding) in manifest
                            for encoding in ("utf-8", "utf-16-le")), f"unexpected app ID in {name}")
                native = [p for p in apk.namelist() if p.endswith(".so")]
                require(sorted(native) == sorted(libraries), name)
                for path, data in libraries.items():
                    require(apk.read(path) == data, f"{name} differs from release AAR at {path}")


def kindle(folder):
    package = DEMO / "kindle/package"
    require(b"application_ID:io.peerconnection.transferdemo_PC:T" in
            (folder / "peer-demo-kindle-ui").read_bytes(), "unexpected Kindle application ID")
    overlay = (folder / "ks-share").read_bytes()
    require(b"--managed\0" in overlay and b"kpm launch peer-transfer-demo\0" in overlay, "overlay handoff")
    require(b"/pdata/.peer-transfer-demo/ks-share" in (folder / "peer-demo-kindle").read_bytes(),
            "agent does not manage the packaged share button")
    expected = {name: package / name for name in (*SCRIPTS, "manifest.json", "mercury.png")}
    expected.update({name: folder / name for name in (*KINDLE, *LICENSES)})
    with tarfile.open(folder / ARCHIVE, "r:gz") as archive:
        require(sorted(archive.getnames()) == sorted(expected), "KPM archive member list")
        for member in archive.getmembers():
            mode = 0o644 if member.name in ("manifest.json", "mercury.png", *LICENSES) else 0o755
            require(member.isfile() and member.mode == mode, member.name)
            require(archive.extractfile(member).read() == expected[member.name].read_bytes(), member.name)
    manifest = json.loads(expected["manifest.json"].read_bytes())
    require(manifest["manifest_version"] == 2 and manifest["id"] == "peer-transfer-demo"
            and manifest["name"] == "Mercury" and manifest["version"] == [1, 0, 1] and manifest["supported_platforms"] == ["kindlehf"],
            "unexpected KPM manifest")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bluetooth", action="store_true", help="verify the separate Bluetooth preview builds")
    args = parser.parse_args()
    label = "Bluetooth" if args.bluetooth else "1.0.0"
    win = STAGE / f"Mercury-Windows-x64-{label}.zip"
    apps = (f"Mercury-Android-{label}-debug.apk",)
    reader = STAGE / ("mercury-bluetooth" if args.bluetooth else "mercury")
    windows(win, args.bluetooth)
    android(apps, args.bluetooth)
    kindle(reader)
    for path in (win, *(STAGE / name for name in apps), reader / ARCHIVE):
        print(sha256(path.read_bytes()).hexdigest(), path.relative_to(ROOT).as_posix(), sep="  ")
