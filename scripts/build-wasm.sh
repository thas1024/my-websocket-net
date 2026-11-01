#!/usr/bin/env bash
# Build the wasm core and its two JavaScript bindings.
#
# The portal (and the Hub that serves it) needs `web/portal/pkg-web/` to exist
# before `cargo build -p wsnet` runs: `crates/wsnet-hub/build.rs` embeds those
# files, and a missing core is a warning there, not an error. Run this first.
#
#   bash scripts/build-wasm.sh
#
# Outputs:
#   web/portal/pkg-web/   --target web     (the browser portal, ES module + wasm)
#   web/portal/pkg/       --target nodejs  (the e2e suite drives the same core)
set -euo pipefail
cd "$(dirname "$0")/.."

# The sandboxed toolchain lives next to the workspace rather than in the user's
# home. Use it only when it is actually there: on a CI runner `CARGO_HOME` must
# stay unset so cargo falls back to `~/.cargo`, which is what the cache and
# `cargo install` populate. Hard-coding the fallback there would make every
# build re-download the registry into an uncached directory.
if [ -z "${CARGO_HOME:-}" ] && [ -d "$PWD/../.tools/cargo" ]; then
  export CARGO_HOME="$PWD/../.tools/cargo"
fi
BUILD_TMP="${WSNET_BUILD_TMP:-$PWD/target/tmp}"
mkdir -p "$BUILD_TMP"
export TMP="$BUILD_TMP" TEMP="$BUILD_TMP" TMPDIR="$BUILD_TMP"

CARGO_FLAGS=()
if [ "${WSNET_OFFLINE:-1}" = "1" ]; then
  CARGO_FLAGS+=(--offline)
fi

echo "=== wasm core (wasm32-unknown-unknown) ==="
cargo build -p wsnet-web --target wasm32-unknown-unknown --release "${CARGO_FLAGS[@]}"
WASM=target/wasm32-unknown-unknown/release/wsnet_web.wasm

WASM_BINDGEN="${WASM_BINDGEN:-$(command -v wasm-bindgen || echo "${CARGO_HOME:-$HOME/.cargo}/bin/wasm-bindgen.exe")}"
if [ ! -x "$WASM_BINDGEN" ] && [ ! -f "$WASM_BINDGEN" ]; then
  echo "wasm-bindgen not found; set WASM_BINDGEN=<path>" >&2
  exit 1
fi

echo "=== bindings for the browser ==="
"$WASM_BINDGEN" --target web --out-dir web/portal/pkg-web "$WASM"

echo "=== bindings for the e2e suite (node) ==="
"$WASM_BINDGEN" --target nodejs --out-dir web/portal/pkg "$WASM"

# The MV3 extension hosts the same core in an offscreen document, so the
# background session keeps running after the portal tab is closed (§10.8). It
# needs its own copy of the wasm and of the modules that drive it; both are
# generated here so there is never a second, hand-maintained version.
echo "=== copy the core into the extension ==="
rm -rf web/extension/pkg web/extension/shared
mkdir -p web/extension/pkg web/extension/shared
cp web/portal/pkg-web/* web/extension/pkg/
cp web/portal/session-link.js web/portal/arm.js web/portal/bytes.js \
   web/portal/exit-service.js web/portal/map-service.js web/portal/services.js \
   web/extension/shared/

ls -l web/portal/pkg-web/wsnet_web_bg.wasm
