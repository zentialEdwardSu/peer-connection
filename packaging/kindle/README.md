# Kindle Scribe package

This KPM v2 package targets the Kindle Scribe firmware 5.20.3 baseline. Run the lifecycle scripts as root with the device's BusyBox shell and standard utilities, including `timeout`. The device must have its writable persistent `/pdata` mounted with root ownership and mode `0755`.

The package installs the daemon, CLI, and controller under `/pdata/.peer-connection-package`. The Kindle profile stores its identity, pairing pins, IPC credentials and runtime state in `/pdata/peer-connection`. Both directories use mode `0700`. KPM can retain the extracted distribution files under `/mnt/us`. Installation leaves system files and boot configuration alone.

## Build

From the repository root, follow [the Kindle build instructions](../../docs/kindle-build.md) to produce the static ARMv7 hard-float binaries. Then use Python 3.8 or newer on the build host.

```sh
python3 packaging/kindle/build-package.py
```

The builder verifies the ELF ABI and static linkage, prints a SHA-256, and writes `target/kindle-package/peer-connection_0.1.0_kindlehf.kpkg`. The flat gzip tar contains the v2 manifest, install/launch/uninstall hooks, controller, smoke test, and both ELF executables. Identical inputs produce identical output with the same gzip implementation. [KPM package format and hooks](https://kindlemodding.org/kindle-dev/kpm/creating-a-package.html)

To package the separate TCP-only build, use another output directory. The two variants share a package ID and version, so choose one per installation and repository.

```sh
python3 packaging/kindle/build-package.py \
  --bin-dir target/kindle-tcp/armv7-unknown-linux-musleabihf/release \
  --output-dir target/kindle-package-tcp
```

## Install and run

For an indexed KPM install, import the artifact with the official helper's `repo add REPOSITORY_MANIFEST KPKG` command. Once the manifest and its corresponding artifacts are hosted and the repository is configured in KPM, run the following on the device. [KPM repository helper](https://github.com/KindleModding/KPM/blob/main/kpm-helper.py)

```sh
kpm install peer-connection
kpm launch peer-connection
```

For a manual release check, transfer the known-good `.kpkg` to `/tmp` and verify its SHA-256. Run from a root shell on the device.

```sh
(
    set -eu
    umask 077
    extract=$(mktemp -d /tmp/peer-kindle-install.XXXXXX)
    tar -xzf /tmp/peer-connection_0.1.0_kindlehf.kpkg -C "$extract"
    sh "$extract/verify.sh"
    rm -f "$extract/manifest.json" "$extract/install.sh" "$extract/launch.sh" \
        "$extract/uninstall.sh" "$extract/peer-service.sh" "$extract/verify.sh" \
        "$extract/peer-connectiond" "$extract/peerctl"
    rmdir "$extract"
)
```

Run `sh verify.sh` from any unpacked release to repeat the smoke test. It installs idempotently, starts the daemon, checks status and probe, and stops the daemon if it started it. Both the service and CLI use the Kindle profile's default state path. Its output includes the device's peer ID and local addresses.

By default the daemon listens on loopback. For a WLAN test, select the Kindle's current unicast address and desired TCP port. Stop the managed instance before changing the listener.

```sh
service=/pdata/.peer-connection-package/peer-service.sh
sh "$service" start --tcp-listen "$KINDLE_WLAN_IP:45454"
sh "$service" status
sh "$service" stop
```

The controller requires the recorded boot ID and process start time to match, then verifies that the installed ELF owns the IPC listener before making a bounded status or graceful shutdown request. If another daemon is using the Kindle profile socket, the controller reports it and leaves that process alone. If startup times out with a live process, the controller retains its record so a later status or stop can act after the IPC listener becomes responsive. The private startup log is `/pdata/.peer-connection-package/daemon.log`.

## Uninstall or upgrade

Use `kpm uninstall peer-connection` for an indexed install, or use the controller for a manual install.

```sh
sh /pdata/.peer-connection-package/peer-service.sh uninstall
```

Both default uninstall and the KPM upgrade hook stop the managed daemon and preserve `/pdata/peer-connection`. If graceful shutdown fails, the controller reports failure and preserves the installed executables. The uninstall hook lets KPM manage its own extracted files.

For an explicit reset, use `sh /pdata/.peer-connection-package/peer-service.sh uninstall --purge` before KPM uninstall. To purge after the payload is already removed, run `sh uninstall.sh --purge` from the unpacked release. Purge removes only the recognized state and IPC files. A symlink, mount, unknown file or wireless recovery journal causes it to stop before deleting any state. Inspect and resolve such files before retrying.

If an interrupted operation leaves `/pdata/.peer-connection-package.lock`, reboot and check that nobody has invoked another lifecycle operation. Use `ls -ld` and `ls -la` to confirm the lock is a real root-owned private directory. The temporary files may include `process` and `go` in the lock and `peer-service.sh`, `peer-connectiond`, `peerctl`, and `daemon.log` in `stage`. Inspect any other entries and leave them in place. Once you have verified the lock and any `stage` are real directories, remove the listed temporary files individually, then use `rmdir` on `stage` if present and on the lock. The next invocation detects a previous boot's process record as stale.

## Host lifecycle test

Build native Linux `peer-connectiond` and `peerctl` from this revision, then run the following as root on a Linux build host with BusyBox and `ip` installed. The test uses private mount, network, and PID namespaces and mounts its own temporary `/pdata` inside a chroot. It runs the archive's real scripts with BusyBox `sh` and substitutes the native Linux binaries for the ARM executables.

```sh
sh packaging/kindle/test-lifecycle.sh /path/to/busybox /path/to/native-binaries \
  target/kindle-package/peer-connection_0.1.0_kindlehf.kpkg
```
