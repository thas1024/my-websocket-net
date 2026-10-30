#!/usr/bin/env bash
# Serve the portal locally for browser testing.
#
# Prereqs (see web/README.md):
#   cargo build -p wsnet-web --target wasm32-unknown-unknown
#   wasm-bindgen --target web --out-dir web/portal/pkg-web \
#       target/wasm32-unknown-unknown/debug/wsnet_web.wasm
#
# A running Hub is also needed, e.g.:
#   cargo build -p wsnet --offline
#   ./target/debug/wsnet.exe hub serve --config web/e2e/hub.toml
#
# Then open http://127.0.0.1:8080  (WS has no CORS restriction, so the page can
# connect to the Hub on any host/port directly).
set -e
cd "$(dirname "$0")/../.."

if [ ! -f web/portal/pkg-web/wsnet_web.js ]; then
  echo "portal glue missing — building it now"
  /c/Users/Administrator/Desktop/workspace/.tools/cargo/bin/wasm-bindgen.exe \
    --target web --out-dir web/portal/pkg-web \
    target/wasm32-unknown-unknown/debug/wsnet_web.wasm
fi

echo "portal:  http://127.0.0.1:8080"
echo "hint:    Hub URL = ws://<hub-host>:<port>/w ; PSK = web/e2e/browser-1.key 的内容"
python -m http.server 8080 --directory web/portal
