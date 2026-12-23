# Mercury for Kindle Scribe 2024

Use firmware 5.20.3 with Véra and KPM v2 already installed. Install `peer-transfer-demo_1.0.1_kindlehf.kpkg` and open **Mercury** from the library. The stable package ID retains your prior private state. Open Mercury on both devices. On the reader, select the Windows or Android peer. When pairing, enter the six digits shown by the other device on the screen asking for them. Received documents appear in `/mnt/us/documents/Mercury/`.

Mercury includes the stock share panel button. Opening the app starts the watcher by default. Use **悬浮按钮** in the lower sidebar to turn it off or on. The preference persists across launches. Open Mercury once after each reboot to start the service. The watcher stops when disabled or when the service exits.

Upgrading the main package stops a verified old watcher and removes the unmodified legacy floating shortcut. The installer leaves any customized shortcut and the separate package registration intact. Remove a remaining `ks-share` package with its original uninstaller if desired. A fresh install needs only Mercury.

The overlay passes a short-lived source reference after the original panel closes. Verify the title, recipient and whole-document page count before sending. Flowing books offer whole-book and annotations-only PDFs. Resolve damaged-page and unlocated-ink warnings before transfer. The source stays read-only. The window can detach from a live session without stopping the service or a confirmed job. Public discovery ends when the window closes.

The Kindle settings sidebar has three tabs. **文件传输** shows nearby devices, a connected recipient when present, and the last three results. **已配对设备** shows known peers and their availability during discovery. Select one to connect, rename it or grant automatic acceptance. **传输历史** shows the persistent history. The sidebar also shows connection state and available document storage. Swipe down in the discovery area to refresh and swipe across lists to change pages. The upper-right close button returns to reading. The share dialog shows the document title and recipient. Tap **发送至** to switch devices before confirming. GTK 2, Pango and Cairo use the reader's fonts without replacing firmware components.

The SDK groups discovery hints into a single list. It prefers reachable LAN. For an eligible direct path the reader can send the current station frequency as a hint. The authenticated BLE offer supplies the actual group frequency and credentials for the secondary interface. The original WLAN must stay connected. Same-channel association uses the supervised Kindle group driver without an extra probe. Cross-channel association requires two fresh IPv4 Echo Replies from the original WLAN gateway. The probe runs at one packet per second, uses the original `wlan0` address and interface, and stops after group cleanup. A lost gateway or changed route ends the connection. No SSH connection is required.

Uninstall removes the library launcher and program binaries. Pairing state at `/pdata/peer-transfer-demo/`, local aliases and received books are retained. An existing library launcher with different contents is left alone.

## Build from Windows

Keep `KS_share` beside the SDK checkout. Build the pinned JPEG XR helper using `KS_share/jxr/build.ps1`. Its directory must contain the binary and three license files. With Zig 0.15.2, LLVM/Clang, GNU readelf, nightly Rust and the `armv7-unknown-linux-musleabihf` target installed, run from the SDK repository root.

```powershell
python demo/kindle/build-windows.py --offline --zig ../KS_share/.local/cross/ziglang/zig.exe
```

The integrated archive is staged under `demo/target/mercury`. Override `--share`, `--kfx` or `--jxr` for another layout. To run the isolated lifecycle test in Linux pass that staging directory as the argument to `test-lifecycle.py`.

## Offline Linux build

Run from the repository root using the installed Zig 0.15.2 and the Rust ARMv7 musl target. `build-arm.sh` stages the static agent, KFX converter, JPEG XR helper, bundled licenses and dynamic ACE helper. It also builds the GTK share button from the sibling KS_share directory using Python 3, Clang and ld.lld. Override `MERCURY_SHARE_DIR`, `MERCURY_KFX_MANIFEST` or `MERCURY_JXR_DIR` for a different sibling project location. The GTK build stages `peer-demo-kindle-ui` in the same directory.

```sh
bash demo/kindle/build-arm.sh target/demo/kindle
ZIG=$(command -v zig) sh demo/kindle/ui-gtk/build.sh
python3 demo/kindle/package/build-package.py
python3 demo/kindle/package/test-lifecycle.py target/demo/kindle
```

The package builder checks ARMv7 hard float, the agent's static linkage and the dynamic binaries' loader, SONAMEs and GLIBC version. The lifecycle test exercises only a temporary filesystem and a local mock UI. The [local IPC protocol](agent/IPC.md) describes the UI and agent boundary.

## UI regression checks

From the SDK root on Linux, run the controller tests with a real local packet socket.

```sh
cc -std=c11 -Wall -Wextra -Werror -O2 demo/kindle/ui-gtk/mock.c -ldl -o /tmp/mercury-gtk-test
/tmp/mercury-gtk-test
```

For hardware layout checks, build `ui-gtk/offscreen.c` with the same ARM compiler flags as `ui-gtk/main.c`. Run only the test executable with `DISPLAY=:0` in an empty private temporary directory on the reader. It uses the production GTK layout with an offscreen window, synthetic events and no access to user documents or the visible framebuffer. It writes fourteen PNGs and checks the window dimensions. The firmware theme may report X11 error 3 when it tries to set a window property on a pixmap. The bounded error trap is specific to the offscreen harness. Physical touch, sleep and e-ink refresh still require separate tests.
