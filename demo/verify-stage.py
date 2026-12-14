"""Check the offline delivery set without installing or launching any client."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import tarfile
from zipfile import ZipFile

DEMO = Path(__file__).resolve().parent
ROOT = DEMO.parent
STAGE = ROOT / "target/demo"
WINDOWS = ("peer-demo.exe", "notelink_windows.dll")
ANDROID = ("peer-transfer-demo-debug.apk", "peer-transfer-demo-release-unsigned.apk")
KINDLE = ("peer-demo-kindle", "peer-demo-kindle-ui", "peer-kindle-ble-helper")
ARCHIVE = "peer-transfer-demo_0.2.0_kindlehf.kpkg"
SCRIPTS = ("install.sh", "uninstall.sh", "launch.sh", "verify.sh", "layout.sh")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def windows():
    for name in WINDOWS:
        data = (STAGE / "windows" / name).read_bytes()
        pe = struct.unpack_from("<I", data, 60)[0]
        require(data[:2] == b"MZ" and data[pe:pe+6] == b"PE\0\0\x64\x86", name)
        flags = struct.unpack_from("<H", data, pe + 22)[0]
        require(bool(flags & 0x2000) == name.endswith(".dll"), name)
    sdk = ROOT / "target/native/win32-x86-64" / WINDOWS[1]
    require(data == sdk.read_bytes(), "Windows DLL differs from SDK")


def android():
    sdk = ROOT / "bindings/android/build/outputs/aar/peer-android-release.aar"
    with ZipFile(sdk) as aar:
        with ZipFile(BytesIO(aar.read("classes.jar"))) as classes:
            excluded = ("AndroidBleBootstrapDiagnostic", "AndroidBleLanHandoff", "BleHandoffBridge",
                        "AndroidBleEchoDiagnostic", "AndroidWifiDirectExperiment")
            for item in classes.namelist():
                require(not Path(item).name.startswith(excluded), f"diagnostic class in release AAR {item}")
        libraries = {
            f"lib/{abi}/libpeer_platform_android.so": aar.read(f"jni/{abi}/libpeer_platform_android.so")
            for abi in ("arm64-v8a", "x86_64")
        }
        for path, data in libraries.items():
            for method in (b"bleEchoRound", b"bleEchoPeripheral", b"bleBootstrapPeripheral", b"bleBootstrapCentral"):
                require(b"NativeBridge_" + method not in data, f"diagnostic JNI export in {path}")
        for name in ANDROID:
            with ZipFile(STAGE / "android" / name) as apk:
                require(apk.testzip() is None, f"CRC error in {name}")
                require("AndroidManifest.xml" in apk.namelist(), name)
                native = [p for p in apk.namelist() if p.endswith(".so")]
                require(sorted(native) == sorted(libraries), name)
                for path, data in libraries.items():
                    require(apk.read(path) == data, f"{name} differs from release AAR at {path}")


def kindle():
    package = DEMO / "kindle/package"
    folder = STAGE / "kindle"
    expected = {name: package / name for name in (*SCRIPTS, "manifest.json")}
    expected.update({name: folder / name for name in KINDLE})
    with tarfile.open(folder / ARCHIVE, "r:gz") as archive:
        require(sorted(archive.getnames()) == sorted(expected), "KPM archive member list")
        for member in archive.getmembers():
            mode = 0o644 if member.name == "manifest.json" else 0o755
            require(member.isfile() and member.mode == mode, member.name)
            require(archive.extractfile(member).read() == expected[member.name].read_bytes(), member.name)
    manifest = json.loads(expected["manifest.json"].read_bytes())
    require(manifest["manifest_version"] == 2 and manifest["id"] == "peer-transfer-demo"
            and manifest["version"] == [0, 2, 0] and manifest["supported_platforms"] == ["kindlehf"],
            "unexpected KPM manifest")


if __name__ == "__main__":
    windows()
    android()
    kindle()
    for platform, names in (("windows", WINDOWS), ("android", ANDROID), ("kindle", (*KINDLE, ARCHIVE))):
        for name in names:
            path = STAGE / platform / name
            print(sha256(path.read_bytes()).hexdigest(), path.relative_to(ROOT).as_posix(), sep="  ")
