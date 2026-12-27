#!/usr/bin/env bash
# End-to-end: the WASM browser core authenticates against a REAL Hub process.
#
#   wsnet hub (real Hub, separate process) <-WebSocket /ws-> Node 22 <-wasm-> wsnet-web core
#
# Usage (repo root):  bash web/e2e/run.sh
# Prereqs: cargo build -p wsnet --offline
#          cargo build -p wsnet-web --target wasm32-unknown-unknown
#          wasm-bindgen --target nodejs --out-dir web/portal/pkg <wasm>   (0.2.128)
set -euo pipefail
cd "$(dirname "$0")/../.."

# The same native binary must drive all three fixtures, including child
# processes started by Node. Override HUB_EXE to verify a release build.
if [[ -z ${HUB_EXE:-} ]]; then
  HUB_EXE=./target/debug/wsnet
  if [[ $(node -p 'process.platform') == win32 ]]; then
    HUB_EXE+=.exe
  fi
fi
if [[ ! -x "$HUB_EXE" ]]; then
  echo "Missing executable: $HUB_EXE (build wsnet or set HUB_EXE)" >&2
  exit 1
fi
export HUB_EXE
# This suite owns the local fixtures. Remote overrides belong to individual tests.
unset HUB_URL HUB_PORT ECHO_PORT PSK_HEX

node --input-type=module <<'JS'
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { startHub } from './web/e2e/lib/map-wire.mjs';
import { assertRunning, stopFixture } from './web/e2e/lib/fixture-process.cjs';

const hub = await startHub(18701, { config: 'web/e2e/hub.toml' });
try {
  for (const name of ['hub-handshake', 'proxy-flow']) {
    console.log(`=== running ${name} ===`);
    const { stdout, stderr } = await promisify(execFile)(process.execPath, [`web/e2e/test-${name}.mjs`]);
    process.stdout.write(stdout);
    process.stderr.write(stderr);
    assertRunning(hub, 'handshake Hub');
  }
} finally {
  await stopFixture(hub, 'handshake Hub');
}
JS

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
