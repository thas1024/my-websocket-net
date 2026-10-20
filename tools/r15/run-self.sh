#!/usr/bin/env bash
# The coder's SELF wiring runner for R15 (Task35).
#
# It does exactly what this role is allowed to do and nothing more:
#   * builds the frozen tree with `--offline --locked -j1 incremental=0`;
#   * runs the changed-crate all-target lint and the new bounded-producer unit tests;
#   * generates the isolated fixture PKI;
#   * starts the owned nginx front (own prefix, own pid, own ports);
#   * runs the SELF gates;
#   * runs the FOUR wiring cells of 15 s each, one process per cell;
#   * stops the front and proves the ports are free.
#
# It never runs the formal sampling matrix (4 cells x 3 repeats x 60 s): that belongs
# to the tester. It never touches the reserved public attempts: those are the
# env-required `#[ignore]`d entries in `tests/r15_front.rs`, run explicitly by the
# formal tester with the remaining two.
#
# Every raw file is new and uniquely named; a red run is never overwritten.
set -uo pipefail

ROOT=/root/wsnet-r15-isolated-20261016
SRC="$ROOT/source/tree"
TOOLS="$ROOT/tools/r15"
EVID="$ROOT/evidence"
RUN="$ROOT/run"
LOCK="$RUN/r15-self.lock"

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
SELF="$TOOLS/self.$STAMP.log"

mkdir -p "$EVID" "$RUN"
# One Cargo/source writer at a time, and no second self run can interleave.
if ! ( set -o noclobber; echo "$$ $STAMP" > "$LOCK" ) 2>/dev/null; then
  echo "REFUSE_SELF_ALREADY_RUNNING lock=$LOCK"
  exit 3
fi
trap 'rm -f "$LOCK"' EXIT

# The isolated build environment: every path lives inside the owned root, and the
# registry is read through the symlink unpack.sh created. Cargo is the toolchain's
# exact 1.98.1 binary.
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

# One integration-test invocation, always with the same frozen source and the same
# isolated target directory.
run_node_test() {
  local name="$1"; shift
  "$CARGO" test --offline --locked --jobs 1 -p wsnet-node --test "$name" -- "$@"
}

echo "SELF_LOG=$SELF"
echo "STAMP=$STAMP"
date -u +"SELF_START_UTC=%Y-%m-%dT%H:%M:%SZ"
SELF_START_MONO=$(date +%s)

step() { echo "=== $* ==="; }

step "frozen source identity"
sha256sum "$ROOT/source/wsnet-r15-source.tar" "$ROOT/source/source-manifest.sha256"
( cd "$SRC" && find . -type f | sort | xargs sha256sum | sha256sum )

step "build"
bash "$TOOLS/build.sh" locked 2>&1 | tail -5

step "changed-crate all-target lint (wsnet-config, wsnet-session, wsnet-node)"
if bash "$TOOLS/build.sh" clippy > "$EVID/$STAMP-r15-self-clippy.raw.txt" 2>&1; then
  echo "clippy=green"
else
  echo "clippy=RED (see $EVID/$STAMP-r15-self-clippy.raw.txt)"
  tail -20 "$EVID/$STAMP-r15-self-clippy.raw.txt"
fi

step "new bounded-producer unit tests (actually executed, 0 filtered)"
if bash "$TOOLS/build.sh" units > "$EVID/$STAMP-r15-self-units.raw.txt" 2>&1; then
  echo "units=green"
else
  echo "units=RED (see $EVID/$STAMP-r15-self-units.raw.txt)"
  tail -30 "$EVID/$STAMP-r15-self-units.raw.txt"
fi
tail -40 "$EVID/$STAMP-r15-self-units.raw.txt"

step "test binaries"
bash "$TOOLS/build.sh" test 2>&1 | tail -5

step "fixture PKI"
# The fixture PKI generator is an `#[ignore]`d test, run explicitly here: an
# unlaunched generator must be a visible failure, and the deploy step below refuses
# to start without the files it produces.
run_node_test r15_certs --ignored --nocapture | tee "$EVID/$STAMP-r15-certs.raw.txt" | tail -20

step "start the owned nginx front (one TLS listener, valid certificate)"
bash "$TOOLS/deploy.sh" 2>&1 | tee "$EVID/$STAMP-r15-deploy.raw.txt" | tail -6
bash "$TOOLS/start-front.sh" start 2>&1 | tee "$EVID/$STAMP-r15-start-front.raw.txt" | tail -10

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

step "SELF gates (real front, production Node wiring; the reserved public attempts excluded)"
# `--skip public_` is load-bearing: the two public TLS-only entries live in this same
# test binary and consume the round's hard public budget. They are the formal tester's.
# `--skip diagnostic` keeps the fallback diagnostic (which asserts nothing) out of the
# timed SELF run; it is invoked explicitly when its trace is wanted.
run_node_test r15_front --ignored --nocapture --test-threads=1 --skip public_ --skip diagnostic 2>&1 \
  | tee "$EVID/$STAMP-r15-self-front.raw.txt" | tail -60

step "four wiring cells, 15 s each (coder SELF budget: 60 s total)"
# The front control state lives in the owned prefix and outlives a test process; put
# it back to the healthy `valid` + no-fault state before the cells so the measurement
# cannot be taken against a faulted or mismatched front.
bash "$TOOLS/start-front.sh" start 2>&1 | tee "$EVID/$STAMP-r15-cells-front-reset.raw.txt" | tail -8
CELLS="$EVID/$STAMP-r15-cells.jsonl"
: > "$CELLS"
CELL_SEED=$((SELF_START_MONO & 0x7fffffff))
for pad in 0 1; do
  for bg in 0 1; do
    echo "--- cell padding=$pad background=$bg ---"
    R15_CELL_ROLE=self \
    R15_CELL_PADDING=$pad R15_CELL_BACKGROUND=$bg \
    R15_CELL_SECONDS=15 R15_CELL_REPEAT=1 R15_CELL_SEED=$((CELL_SEED + pad * 2 + bg)) \
    R15_CELL_DIRECTION=C2S-business-forward-to-echo \
    R15_CELL_OUTPUT="$CELLS" \
      run_node_test r15_measure --ignored --nocapture --test-threads=1 one_configured_cell \
      2>&1 | tee "$EVID/$STAMP-r15-cell-pad$pad-bg$bg.raw.txt" | tail -8
  done
done
echo "cells_file=$CELLS lines=$(wc -l < "$CELLS")"
sha256sum "$CELLS"
cat "$CELLS"

step "stop the front and prove the ports are free"
bash "$TOOLS/cleanup.sh" 2>&1 | tee "$EVID/$STAMP-r15-cleanup.raw.txt" | tail -20

SELF_END_MONO=$(date +%s)
echo "self_native_seconds=$((SELF_END_MONO - SELF_START_MONO)) budget_seconds=1800 excluding_compile=true"
date -u +"SELF_END_UTC=%Y-%m-%dT%H:%M:%SZ"
echo "SELF_DONE"
