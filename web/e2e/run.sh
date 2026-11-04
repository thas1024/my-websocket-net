#!/usr/bin/env bash
# End-to-end: the WASM browser core authenticates against a REAL Hub process.
#
#   wsnet hub (real Hub, separate process) <-WebSocket /ws-> Node 22 <-wasm-> wsnet-web core
#
# Usage (repo root):  bash web/e2e/run.sh
# Prereqs: cargo build -p wsnet --offline
#          cargo build -p wsnet-web --target wasm32-unknown-unknown
#          wasm-bindgen --target nodejs --out-dir web/portal/pkg <wasm>   (0.2.128)
set -e
cd "$(dirname "$0")/../.."

echo "=== starting real Hub (wsnet hub serve) on 127.0.0.1:18701 ==="
./target/debug/wsnet.exe hub serve --config web/e2e/hub.toml &
HUB_PID=$!
trap 'kill $HUB_PID 2>/dev/null || true' EXIT

sleep 1
echo "=== running the wasm handshake e2e ==="
node web/e2e/test-hub-handshake.mjs

echo "=== running the wasm proxy-flow e2e (real TCP echo through the Hub) ==="
node web/e2e/test-proxy-flow.mjs

# Starts its own Hub (web/e2e/hub-map.toml on :18702): the mapped-service path
# needs a second node to be the caller, and the fixture above is single-node.
echo "=== running the mapped-service e2e (HTTP + WS through a real Hub) ==="
node web/e2e/test-map-service.mjs

# Self-contained (its own Hub + TLS mitm, see the file header): the camouflage
# regression gate from CAMO-HARDENING-PLAN.md §6. C3/C4 assertions are skips
# until their batches land. The default 90 s capture window (P0-3) is long
# enough for the idle/entropy gates to be opened without re-tuning.
echo "=== running the camo regression gate (headers through a TLS mitm) ==="
node web/e2e/test-camo-regression.cjs
