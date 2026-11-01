#!/usr/bin/env bash
# Build THE artifact.
#
# A wsnet deployment is one file. `wsnet` is both the Hub (`wsnet hub serve`) and
# the client (`wsnet run`), and the Hub serves its own image at `/download/`
# together with the browser portal and the extension — all compiled in. There is
# deliberately no tarball and no directory tree to assemble: anything a second
# file could carry, the Hub hands out instead.
#
#   bash scripts/release.sh             # release build
#   bash scripts/release.sh --debug     # faster, unoptimised (same layout)
#
# Output:
#   release/wsnet-<version>-<target>[.exe]
#
# Copy that one file to the server, `chmod +x`, and run
# `wsnet hub serve --config server.toml`.
set -euo pipefail
cd "$(dirname "$0")/.."

PROFILE=release
for argument in "$@"; do
  case "$argument" in
    --debug) PROFILE=debug ;;
    *) echo "unknown option: $argument" >&2; exit 2 ;;
  esac
done

# The sandboxed toolchain needs the GNU linker env; a normal machine ignores it.
# Only adopt the sandbox `CARGO_HOME` when it is really there, so a CI runner
# (where it is not) keeps cargo's own `~/.cargo` and its cache.
if [ -z "${CARGO_HOME:-}" ] && [ -d "$PWD/../.tools/cargo" ]; then
  export CARGO_HOME="$PWD/../.tools/cargo"
fi
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER:-x86_64-w64-mingw32-gcc}"
# Force the compiler's temp dir into the workspace. An inherited TMP that the
# build cannot write to fails deep inside the linker ("Cannot create temporary
# file in …: Permission denied"), which looks like a compiler bug.
BUILD_TMP="${WSNET_BUILD_TMP:-$PWD/target/tmp}"
mkdir -p "$BUILD_TMP"
export TMP="$BUILD_TMP" TEMP="$BUILD_TMP" TMPDIR="$BUILD_TMP"

# Offline by default (the sandbox has no network); CI sets WSNET_OFFLINE=0.
CARGO_FLAGS=()
if [ "${WSNET_OFFLINE:-1}" = "1" ]; then
  CARGO_FLAGS+=(--offline)
fi

VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
[ -n "$VERSION" ] || VERSION=0.0.0
TARGET=$(rustc -vV | sed -n 's/^host: //p')

# The portal and the extension are compiled into the Hub, so they have to exist
# before the Hub is built. Rebuild them unconditionally: a stale wasm core would
# be embedded and served to every browser that joins.
echo "=== wasm core + bindings ==="
bash scripts/build-wasm.sh

echo "=== the binary ($PROFILE) ==="
cargo build --profile "$PROFILE" -p wsnet "${CARGO_FLAGS[@]}"

mkdir -p release
BIN="target/$PROFILE/wsnet.exe"
[ -f "$BIN" ] || BIN="target/$PROFILE/wsnet"
OUT="release/wsnet-$VERSION-$TARGET"
case "$BIN" in *.exe) OUT="$OUT.exe" ;; esac
cp "$BIN" "$OUT"

echo
echo "artifact: $OUT"
ls -lh "$OUT" | awk '{print "  size  : " $5}'
echo "  serves: /portal/  /download/wsnet  /download/extension.zip"

# A second, disguised build of the extension: neutral name/description, neutral
# UI copy, minified + string-encrypted code. Same source, generated on demand —
# see scripts/extension-variants.json for the branding. It is NOT embedded in
# the Hub (the Hub keeps serving the normal archive); hand it out separately.
echo
echo "=== disguised extension variant ==="
NODE_BIN="${NODE_BIN:-node}"
if command -v "$NODE_BIN" >/dev/null 2>&1; then
  "$NODE_BIN" scripts/extension-variant.mjs --variant disguise --zip "release/extension-disguise.zip"
else
  echo "  skipped: no node on PATH (set NODE_BIN to build the disguised variant)" >&2
fi
