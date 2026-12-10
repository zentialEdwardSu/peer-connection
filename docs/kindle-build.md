# Build the Kindle Scribe binaries

The build targets the Kindle Scribe 5.20.3 with an ARMv7 hard-float userspace on Linux 4.9.77. Both executables link statically against musl, so they require no glibc symbols or dynamic loader on the device.

## Build

Use a Linux or WSL shell with Bash, the repository Rust toolchain, Zig 0.15.2, and GNU `readelf` from binutils. Run these commands from the repository root.

```sh
rustup target add armv7-unknown-linux-musleabihf
bash scripts/build-kindle.sh
```

Set `ZIG` or `READELF` to an executable path if needed. The build enables QUIC by default. Use a separate target directory for the TCP-only build.

```sh
CARGO_TARGET_DIR=target/kindle-tcp bash scripts/build-kindle.sh --no-default-features
```

The default build prints both paths after checking that the executables are ARMv7 hard-float ELF files with static linkage.

- `target/armv7-unknown-linux-musleabihf/release/peerctl`
- `target/armv7-unknown-linux-musleabihf/release/peer-connectiond`

These are the inputs for deployment or packaging. An explicit `CARGO_TARGET_DIR` replaces `target` in those paths.

## Check on a build host

With QEMU user-mode installed, run each binary's help command to smoke-test ARM instruction execution.

```sh
bin=target/armv7-unknown-linux-musleabihf/release
qemu-arm -cpu cortex-a7 "$bin/peerctl" --help
qemu-arm -cpu cortex-a7 "$bin/peer-connectiond" --help
```

QEMU user-mode uses the build host's kernel. For physical Linux 4.9.77 results and WP7 deployment, see the [Scribe hardware record](kindle-wifi.md) and [Kindle package instructions](../packaging/kindle/).
