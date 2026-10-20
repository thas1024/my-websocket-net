#!/usr/bin/env bash
# R15 isolated Linux build (DESIGN.md sections 6.4-6.8, 11; R15 Task35).
#
# Runs on root@192.168.100.71 inside the one root this task owns:
#   /root/wsnet-r15-isolated-20261016
#
# It never touches the R14 root, the system trust store, /root/.cargo's own config
# files, or any package manager. HOME/CARGO_HOME/TMPDIR/CARGO_TARGET_DIR all point
# inside the owned root, so nothing this build writes escapes it.
#
# R15 Task35 batch rectification: `check`, `test` and `clippy` cover **every changed
# crate** (`wsnet-config`, `wsnet-session`, `wsnet-node`) with `--all-targets`, and
# `units` actually *executes* the new bounded-producer unit tests instead of only
# building them.
#
# Usage: build.sh <locked|check|test|clippy|units> [extra cargo args...]
set -euo pipefail

ROOT=/root/wsnet-r15-isolated-20261016
# The frozen source tree is unpacked by unpack.sh from the packed archive; it is
# the only thing this build compiles, and its identity is the packed manifest.
SRC="$ROOT/source/tree"
TOOLS="$ROOT/tools"
BUILD="$ROOT/build"
RUN="$ROOT/run"
EVID="$ROOT/evidence"

TOOLCHAIN=/root/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin
RUSTC="$TOOLCHAIN/rustc"
CARGO="$TOOLCHAIN/cargo"
# `cargo clippy` finds `cargo-clippy` on PATH, and the isolated HOME/CARGO_HOME this
# script sets would otherwise hide the toolchain's own bin directory.
export PATH="$TOOLCHAIN:$PATH"

mkdir -p "$SRC" "$TOOLS" "$BUILD" "$RUN" "$EVID"

# The isolated build environment. CARGO_HOME points at the owned root so the
# registry is read through an explicit path and no build writes into
# /root/.cargo; the registry itself is shared read-only by pointing CARGO_HOME's
# index/cache at the shipped ones through symlinks created by unpack.sh.
export HOME="$ROOT"
export CARGO_HOME="$ROOT/tools/cargo-home"
export TEMP="$BUILD/tmp"
export TMPDIR="$BUILD/tmp"
export CARGO_TARGET_DIR="$BUILD/target"
export RUSTC="$RUSTC"
export CARGO_NET_OFFLINE=true
# Deterministic, reproducible compilation: no incremental cache to go stale.
export CARGO_INCREMENTAL=0
mkdir -p "$TEMP" "$TMPDIR" "$CARGO_HOME"

mode="${1:-check}"
shift || true

echo "R15 build mode=$mode root=$ROOT"
date -u +"START_UTC=%Y-%m-%dT%H:%M:%SZ"
echo "free_mem_kib=$(awk '/MemAvailable/{print $2}' /proc/meminfo)"
echo "disk_avail=$(df -Pk "$ROOT" | awk 'NR==2{print $4}')"
"$RUSTC" -Vv
"$CARGO" -V

cd "$SRC"

base=(--offline --locked --jobs 1)
# Every crate this task changed. `-p wsnet-node` alone typechecks the other two only
# as dependencies and lints neither.
changed=(-p wsnet-config -p wsnet-session -p wsnet-node)

case "$mode" in
  check)
    exec "$CARGO" check "${base[@]}" "${changed[@]}" --all-targets "$@"
    ;;
  test)
    exec "$CARGO" test "${base[@]}" "${changed[@]}" --no-run "$@"
    ;;
  clippy)
    exec "$CARGO" clippy "${base[@]}" "${changed[@]}" --all-targets -- -D warnings "$@"
    ;;
  units)
    # The bounded-producer unit tests the earlier revision never executed. Each crate's
    # whole lib target runs (no filter, so `0 filtered`), and the header lines below
    # print the new test names and the full summary. `--no-run` is never used.
    status=0
    run_units() {
      local label="$1"; shift
      echo "=== $label ==="
      local out
      if out=$("$CARGO" test "${base[@]}" "$@" -- --nocapture 2>&1); then
        printf '%s\n' "$out"
      else
        printf '%s\n' "$out"
        echo "units_${label}_exit=1"
        status=1
        return 0
      fi
      echo "units_${label}_summary=$(printf '%s\n' "$out" | grep -E '^test result:' | tail -1)"
      echo "units_${label}_new_tests=$(printf '%s\n' "$out" | grep -E '^test (padding|extra_budget|tests)::' | wc -l)"
      local passed
      passed=$(printf '%s\n' "$out" | grep -oE '[0-9]+ passed' | tail -1 | grep -oE '^[0-9]+' || echo 0)
      if [ "${passed:-0}" = "0" ]; then
        echo "units_${label}_REFUSE_ZERO_PASSED"
        status=1
      fi
    }
    run_units session_lib -p wsnet-session --lib
    run_units config_lib -p wsnet-config --lib
    echo "units_exit=$status"
    exit "$status"
    ;;
  locked)
    exec "$CARGO" build "${base[@]}" -p wsnet-node "$@"
    ;;
  *)
    echo "unknown mode: $mode" >&2
    exit 2
    ;;
esac
