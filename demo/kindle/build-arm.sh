#!/usr/bin/env bash
set -euo pipefail

repo=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd -- "$repo"
stage=${1:-target/demo/kindle}
mkdir -p -- "$stage"
stage=$(cd -- "$stage" && pwd -P)
target=armv7-unknown-linux-musleabihf
export CARGO_TARGET_DIR="${KINDLE_BUILD_DIR:-$repo/target/demo-phase234/kindle-arm}"
export DEMO_KINDLE_ZIG
DEMO_KINDLE_ZIG=$(command -v "${ZIG:-zig}")
if [[ $DEMO_KINDLE_ZIG != /* ]]; then DEMO_KINDLE_ZIG="$PWD/$DEMO_KINDLE_ZIG"; fi
tools=$(mktemp -d)
trap 'rm -f -- "$tools/cc" "$tools/ar"; rmdir -- "$tools"' EXIT
cat > "$tools/cc" <<'EOF'
#!/usr/bin/env bash
args=()
for arg; do
    if [[ $arg != -Wl,-O1 ]]; then args+=("$arg"); fi
done
exec "$DEMO_KINDLE_ZIG" cc "${args[@]}" -target arm-linux.4.9-musleabihf -mcpu=cortex_a7
EOF
cat > "$tools/ar" <<'EOF'
#!/usr/bin/env bash
exec "$DEMO_KINDLE_ZIG" ar "$@"
EOF
chmod 700 "$tools/cc" "$tools/ar"
export CC_armv7_unknown_linux_musleabihf="$tools/cc"
export AR_armv7_unknown_linux_musleabihf="$tools/ar"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER="$tools/cc"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUSTFLAGS='-C target-feature=+crt-static -C link-self-contained=no'

cargo build --manifest-path demo/Cargo.toml --locked --offline --release --target "$target" -p peer-demo-kindle
install -m 755 "$CARGO_TARGET_DIR/$target/release/peer-demo-kindle" "$stage/peer-demo-kindle"
kfx_manifest=${MERCURY_KFX_MANIFEST:-}
if [[ -z "$kfx_manifest" ]]; then
    kfx_manifest="$repo/../KS_share/kfxlib/Cargo.toml"
fi
[[ -f "$kfx_manifest" ]] || { echo "Set MERCURY_KFX_MANIFEST to the export tool's Cargo.toml" >&2; exit 1; }
cargo build --manifest-path "$kfx_manifest" --locked --offline --release --target "$target"
install -m 755 "$CARGO_TARGET_DIR/$target/release/mercury-kfx" "$stage/mercury-kfx"
jxr_dir=${MERCURY_JXR_DIR:-"$(dirname -- "$kfx_manifest")/../jxr"}
install -m 755 "$jxr_dir/mercury-jxr" "$stage/mercury-jxr"
for file in LICENSE.jxrlib LICENSE.musl LICENSE.zig; do
    install -m 644 "$jxr_dir/$file" "$stage/$file"
done
share_dir=${MERCURY_SHARE_DIR:-"$(dirname -- "$kfx_manifest")/.."}
python3 "$share_dir/build.py" floating --output "$stage/ks-share"
ZIG="$DEMO_KINDLE_ZIG" sh native/kindle/build-helper.sh "$CARGO_TARGET_DIR/helper"
install -m 755 "$CARGO_TARGET_DIR/helper/peer-kindle-ble-helper" "$stage/peer-kindle-ble-helper"
python3 demo/kindle/package/build-package.py --bin-dir "$stage" --verify-agent
