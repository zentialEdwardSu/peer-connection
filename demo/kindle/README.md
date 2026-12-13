# Kindle Scribe

The package targets Kindle Scribe 2024 firmware 5.20.3 with Véra and KPM v2. After installing `peer-transfer-demo_0.2.0_kindlehf.kpkg`, open **近传** from the library. Select LAN or P2P and select the device advertising the matching network. On the first connection enter the six digits displayed by the other device. Confirmed pins can resume without a code. Received books appear in `/mnt/us/documents/PeerDemo/`.

For P2P, same-channel association uses the supervised Kindle group driver without an extra probe. Cross-channel association requires two fresh IPv4 Echo Replies from the original WLAN gateway. The probe runs at one packet per second, uses the original `wlan0` address and interface, and stops after group cleanup. A lost gateway or changed route ends the connection. No SSH connection is required.

Uninstall removes the library launcher and program binaries. Pairing state at `/pdata/peer-transfer-demo/`, local aliases and received books are retained. An existing library launcher with different contents is left alone.

## Offline build

Run from the repository root using the installed Zig 0.15.2 and the Rust ARMv7 musl target. `build-arm.sh` stages the static agent and the dynamic ACE helper. The GTK build stages `peer-demo-kindle-ui` in the same directory.

```sh
bash demo/kindle/build-arm.sh target/demo/kindle
ZIG=$(command -v zig) sh demo/kindle/ui-gtk/build.sh
python3 demo/kindle/package/build-package.py
python3 demo/kindle/package/test-lifecycle.py target/demo/kindle
```

The package builder checks ARMv7 hard float, the agent's static linkage and the dynamic binaries' loader, SONAMEs and GLIBC version. The lifecycle test exercises only a temporary filesystem and a local mock UI. The [local IPC protocol](agent/IPC.md) describes the UI and agent boundary.
