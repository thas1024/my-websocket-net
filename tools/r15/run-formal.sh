#!/usr/bin/env bash
# The FORMAL sampling runner for R15 (Task36). It is run by the independent tester,
# never by the coder.
#
# Matrix, fixed by the ledger: 4 cells (padding off/on x background off/on) x 3 repeats
# x 60 s = 720 s of measurement (12 minutes), plus the two reserved public TLS-only
# attempts through the product's own trust configuration.
#
# It compiles nothing new: it unpacks the frozen revision, builds it, starts the owned
# front, runs the matrix, then the public entries, then stops the front.
set -uo pipefail

ROOT=/root/wsnet-r15-isolated-20261016
SRC="$ROOT/source/tree"
TOOLS="$ROOT/tools/r15"
EVID="$ROOT/evidence"
RUN="$ROOT/run"
LOCK="$RUN/r15-formal.lock"

STAMP=$(date -u +%Y%m%dT%H%M%SZ)

mkdir -p "$EVID" "$RUN"
if ! ( set -o noclobber; echo "$$ $STAMP" > "$LOCK" ) 2>/dev/null; then
  echo "REFUSE_FORMAL_ALREADY_RUNNING lock=$LOCK"
  exit 3
fi
trap 'rm -f "$LOCK"' EXIT

export HOME="$ROOT"
export CARGO_HOME="$ROOT/tools/cargo-home"
export CARGO_TARGET_DIR="$ROOT/build/target"
export TEMP="$ROOT/build/tmp"
export TMPDIR="$ROOT/build/tmp"
export CARGO_NET_OFFLINE=true
export CARGO_INCREMENTAL=0
export RUSTC=/root/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc
export CARGO=/root/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo
export PATH=/root/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH
mkdir -p "$TEMP" "$CARGO_HOME"
cd "$SRC"

run_node_test() {
  local name="$1"; shift
  "$CARGO" test --offline --locked --jobs 1 -p wsnet-node --test "$name" -- "$@"
}

date -u +"FORMAL_START_UTC=%Y-%m-%dT%H:%M:%SZ"
FORMAL_START_MONO=$(date +%s)

echo "=== frozen source identity ==="
sha256sum "$ROOT/source/wsnet-r15-source.tar" "$ROOT/source/source-manifest.sha256"

echo "=== build the frozen revision ==="
bash "$TOOLS/build.sh" locked 2>&1 | tail -5

echo "=== fixture PKI + owned front ==="
run_node_test r15_certs --ignored --nocapture | tee "$EVID/$STAMP-r15-formal-certs.raw.txt" | tail -20
bash "$TOOLS/deploy.sh" 2>&1 | tee "$EVID/$STAMP-r15-formal-deploy.raw.txt" | tail -6
bash "$TOOLS/start-front.sh" start 2>&1 | tee "$EVID/$STAMP-r15-formal-start-front.raw.txt" | tail -10

export R15_FRONT_CA_FILE="$ROOT/frontend/nginx-r15/certs/ca.pem"
export R15_FRONT_OTHER_CA_FILE="$ROOT/frontend/nginx-r15/certs/other-ca.pem"
export R15_FRONT_RUN_DIR="$ROOT/frontend/run"
export R15_FRONT_ACCESS_LOG="$ROOT/frontend/nginx-r15/logs/access.log"
export R15_FRONT_TLS_URL="https://127.0.0.1:18453"
export R15_FRONT_HTTP_URL="http://127.0.0.1:18490"
export R15_FRONT_RESOURCE_URL="https://127.0.0.1:18453/www/asset.txt"
export R15_FRONT_HUB_PORT=18491
export R15_FRONT_START_SH="$TOOLS/start-front.sh"
export R15_FRONT_CERT_DIR="$ROOT/frontend/nginx-r15/certs"

echo "=== functional gates (real front, production Node wiring) ==="
run_node_test r15_front --ignored --nocapture --test-threads=1 \
  --skip public_ --skip diagnostic 2>&1 | tee "$EVID/$STAMP-r15-formal-front.raw.txt" | tail -80

echo "=== formal matrix: 4 cells x 3 repeats x 60 s = 720 s ==="
CELLS="$EVID/$STAMP-r15-formal-cells.jsonl"
: > "$CELLS"
CELL_SEED=$((FORMAL_START_MONO & 0x7fffffff))
for pad in 0 1; do
  for bg in 0 1; do
    for repeat in 1 2 3; do
      echo "--- cell padding=$pad background=$bg repeat=$repeat ---"
      R15_CELL_ROLE=formal \
      R15_CELL_PADDING=$pad R15_CELL_BACKGROUND=$bg \
      R15_CELL_SECONDS=60 R15_CELL_REPEAT=$repeat \
      R15_CELL_SEED=$((CELL_SEED + pad * 100 + bg * 10 + repeat)) \
      R15_CELL_DIRECTION=C2S-business-forward-to-echo \
      R15_CELL_OUTPUT="$CELLS" \
        run_node_test r15_measure --ignored --nocapture --test-threads=1 one_configured_cell \
        2>&1 | tee "$EVID/$STAMP-r15-formal-cell-pad$pad-bg$bg-r$repeat.raw.txt" | tail -8
    done
  done
done
echo "formal_cells_file=$CELLS lines=$(wc -l < "$CELLS")"
sha256sum "$CELLS"

FORMAL_END_MONO=$(date +%s)
echo "formal_native_seconds=$((FORMAL_END_MONO - FORMAL_START_MONO)) budget_seconds=1800 excluding_compile=true"

echo "=== reserved public TLS-only attempts (2 of 4 remain) ==="
if [ -n "${R15_PUBLIC_TLS_TARGET:-}" ] && [ -n "${R15_PUBLIC_TLS_RECEIPTS:-}" ]; then
  run_node_test r15_front --ignored --nocapture --test-threads=1 public_ 2>&1 \
    | tee "$EVID/$STAMP-r15-formal-public.raw.txt" | tail -40
else
  echo "PUBLIC_ATTEMPTS_NOT_RUN: export R15_PUBLIC_TLS_TARGET and R15_PUBLIC_TLS_RECEIPTS"
  echo "default_public_product_positive=NOT_EXECUTED"
fi

echo "=== stop the front and prove the three ports are free ==="
bash "$TOOLS/cleanup.sh" 2>&1 | tee "$EVID/$STAMP-r15-formal-cleanup.raw.txt" | tail -20

date -u +"FORMAL_END_UTC=%Y-%m-%dT%H:%M:%SZ"
echo "FORMAL_DONE"
