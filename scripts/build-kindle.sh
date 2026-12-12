#!/usr/bin/env bash
set -euo pipefail

if [[ $# -gt 1 || ( $# -eq 1 && ${1-} != --no-default-features ) ]]; then
    printf 'Usage: bash scripts/build-kindle.sh [--no-default-features]\n' >&2
    exit 2
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
target=armv7-unknown-linux-musleabihf
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"
export PEER_KINDLE_ZIG
PEER_KINDLE_ZIG="$(command -v "${ZIG:-zig}")" || {
    printf 'Install Zig or set ZIG to its executable path.\n' >&2
    exit 1
}
if [[ $PEER_KINDLE_ZIG != /* ]]; then
    PEER_KINDLE_ZIG="$PWD/$PEER_KINDLE_ZIG"
fi

tool_dir="$(mktemp -d)"
trap 'rm -f -- "$tool_dir/cc" "$tool_dir/ar"; rmdir -- "$tool_dir"' EXIT
cat > "$tool_dir/cc" <<'EOF'
#!/usr/bin/env bash
# Zig's LLD ignores the legacy linker optimization flag rustc emits in release builds.
args=()
for arg; do
    if [[ $arg != -Wl,-O1 ]]; then
        args+=("$arg")
    fi
done
# Override the target and CPU spellings cc-rs emits for Clang.
exec "$PEER_KINDLE_ZIG" cc "${args[@]}" -target arm-linux.4.9-musleabihf -mcpu=cortex_a7
EOF
cat > "$tool_dir/ar" <<'EOF'
#!/usr/bin/env bash
exec "$PEER_KINDLE_ZIG" ar "$@"
EOF
chmod +x "$tool_dir/cc" "$tool_dir/ar"

# Use one musl toolchain for the Rust link, startup objects, and native code.
export CC_armv7_unknown_linux_musleabihf="$tool_dir/cc"
export AR_armv7_unknown_linux_musleabihf="$tool_dir/ar"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER="$tool_dir/cc"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS='-C target-feature=+crt-static -C link-self-contained=no'

cargo build --offline --locked --release --target "$target" -p peerctl -p peer-connectiond "$@"

for binary in peerctl peer-connectiond; do
    artifact="$CARGO_TARGET_DIR/$target/release/$binary"
    header="$(LC_ALL=C "${READELF:-readelf}" -hW "$artifact")"
    attributes="$(LC_ALL=C "${READELF:-readelf}" -AW "$artifact")"
    segments="$(LC_ALL=C "${READELF:-readelf}" -lW "$artifact")"
    dynamic="$(LC_ALL=C "${READELF:-readelf}" -dW "$artifact")"
    if [[ $header != *ELF32* || $header != *'hard-float ABI'* ]] ||
        ! grep -Eq 'Machine:[[:space:]]+ARM$' <<< "$header" ||
        ! grep -Eq 'Tag_CPU_arch:[[:space:]]+v7$' <<< "$attributes" ||
        grep -Eq '^[[:space:]]+INTERP[[:space:]]' <<< "$segments" ||
        grep -Fq '(NEEDED)' <<< "$dynamic"; then
        printf 'Expected a static ARMv7 hard-float ELF: %s\n' "$artifact" >&2
        exit 1
    fi
    printf '%s\n' "$artifact"
done
