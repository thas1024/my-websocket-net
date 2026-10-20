#!/usr/bin/env bash
# Offline coder SELF gates for the isolated Linux workspace; always performs owned-prefix cleanup.
set -Eeuo pipefail
umask 077
ROOT=/root/wsnet-r14-isolated-20261015
OWNER='owner=R14-task29-codex-oneapi-gpt-6-luna'
SOURCE="$ROOT/source"
PREFIX="$ROOT/frontend/nginx-r14"
EVIDENCE="$ROOT/evidence"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
[[ "$(id -u)" == 0 && -d "$ROOT" && ! -L "$ROOT" && "$(realpath -e -- "$ROOT")" == "$ROOT" ]] || { echo 'R14 runner requires the canonical authorized root as root' >&2; exit 20; }
[[ "$(head -n1 "$ROOT/.r14-owner-marker")" == "$OWNER" ]] || { echo 'R14 root owner marker mismatch' >&2; exit 21; }
[[ -d "$SOURCE" && ! -L "$SOURCE" && -d "$PREFIX" && ! -L "$PREFIX" ]] || { echo 'R14 source or frontend prefix missing' >&2; exit 22; }
mkdir -p "$ROOT/build/home" "$ROOT/build/cargo-home" "$ROOT/build/tmp" "$ROOT/build/target" "$ROOT/build/run" "$EVIDENCE"
chmod 700 "$ROOT/build" "$ROOT/build/home" "$ROOT/build/cargo-home" "$ROOT/build/tmp" "$ROOT/build/run"
# Derive and pin direct installed toolchain executables before isolating HOME.
HOST_HOME=${HOME:?initial root HOME is required}
# SSH non-login shells omit the root Cargo shim directory; use the preinstalled, read-only toolchain.
export PATH="$HOST_HOME/.cargo/bin:$PATH"
RUSTUP_BIN=$(readlink -e "$(command -v rustup)")
export RUSTUP_HOME="$HOST_HOME/.rustup" RUSTUP_TOOLCHAIN=stable-x86_64-unknown-linux-gnu
CARGO_BIN=$("$RUSTUP_BIN" which cargo)
RUSTC_BIN=$("$RUSTUP_BIN" which rustc)
RUSTDOC_BIN=$("$RUSTUP_BIN" which rustdoc)
[[ -x "$CARGO_BIN" && -x "$RUSTC_BIN" && -x "$RUSTDOC_BIN" ]] || { echo 'direct Cargo/Rust compiler executables are unavailable' >&2; exit 23; }
# Copy only public registry source/cache; never copy global cargo config or credentials.
if [[ -d "$HOST_HOME/.cargo/registry" && ! -e "$ROOT/build/cargo-home/registry" ]]; then
  cp -a -- "$HOST_HOME/.cargo/registry" "$ROOT/build/cargo-home/registry"
fi
export HOME="$ROOT/build/home" CARGO_HOME="$ROOT/build/cargo-home"
export TEMP="$ROOT/build/tmp" TMP="$ROOT/build/tmp" TMPDIR="$ROOT/build/tmp"
export CARGO_TARGET_DIR="$ROOT/build/target" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export RUSTC="$RUSTC_BIN" RUSTDOC="$RUSTDOC_BIN"
export R14_FRONT_CA_FILE="$PREFIX/certs/localhost-ca.crt"
export R14_FRONT_RUN_DIR="$ROOT/build/run" R14_FRONT_URL='https://localhost:18443' R14_FRONT_HUB_PORT=18481
export R14_FRONT_ACCESS_LOG="$PREFIX/logs/access.log"
CURL_BIN=$(command -v curl)
[[ -x "$CURL_BIN" ]] || { echo 'pinned curl executable is unavailable' >&2; exit 24; }
CURL_VERSION=$("$CURL_BIN" --version)
[[ "$CURL_VERSION" == curl\ 7.81.* && "$CURL_VERSION" == *HTTP2* ]] || { echo 'R14 authenticated reuse gate requires curl 7.81 with HTTP/2 support' >&2; exit 24; }
export R14_CURL_BIN="$CURL_BIN"
[[ -s "$R14_FRONT_CA_FILE" && -s "$PREFIX/logs/nginx.pid" && -f "$R14_FRONT_ACCESS_LOG" ]] || { echo 'isolated CA, metadata log, or nginx master is not deployed' >&2; exit 24; }
PID=$(<"$PREFIX/logs/nginx.pid")
[[ "$PID" =~ ^[0-9]+$ && -e "/proc/$PID/exe" ]] || { echo 'invalid or absent owned nginx master PID' >&2; exit 25; }
[[ "$(realpath -e -- "/proc/$PID/exe")" == "$ROOT/tools/nginx-1.30.6/usr/sbin/nginx" ]] || { echo 'nginx PID is not the pinned owned package binary' >&2; exit 26; }

run_gate() {
  local label=$1; shift
  local logfile="$EVIDENCE/${STAMP}-${label}.raw.txt"
  local record="$EVIDENCE/${STAMP}-${label}.receipt.txt"
  {
    printf 'utc_start=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'cwd=%s\n' "$SOURCE"
    printf 'cargo=%s\nrustc=%s\nrustdoc=%s\n' "$CARGO_BIN" "$RUSTC_BIN" "$RUSTDOC_BIN"
    printf 'command='; printf '%q ' "$@"; printf '\n'
  } > "$record"
  set +e
  (cd "$SOURCE" && "$@") > "$logfile" 2>&1
  local code=$?
  set -e
  printf 'exit=%s\nutc_end=%s\nraw=%s\n' "$code" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$logfile" >> "$record"
  printf 'R14_GATE label=%s exit=%s receipt=%s raw=%s\n' "$label" "$code" "$record" "$logfile"
  return "$code"
}
status=0
run_gate check "$CARGO_BIN" check --offline --locked -p wsnet-node --all-targets || status=$?
if [[ "$status" == 0 ]]; then
  run_gate clippy "$CARGO_BIN" clippy --offline --locked -p wsnet-node --all-targets -- -D warnings || status=$?
fi
if [[ "$status" == 0 ]]; then
  run_gate tls-diagnostic "$CARGO_BIN" test --offline --locked -p wsnet-node --test r14_front -- --ignored --exact rustls_private_ca_diagnostic_with_default_negative_control --nocapture || status=$?
fi
if [[ "$status" == 0 ]]; then
  run_gate live-self "$CARGO_BIN" test --offline --locked -p wsnet-node --test r14_front -- --ignored --exact authenticated_post_through_real_nginx_reaches_tcp_target --nocapture || status=$?
fi
if [[ "$status" == 0 ]]; then
  run_gate authenticated-reuse "$CARGO_BIN" test --offline --locked -p wsnet-node --test r14_front -- --ignored --exact authenticated_h1_h2_reuse_and_cross_session_chain --nocapture || status=$?
fi
printf 'R14_SELF_FINAL stamp=%s exit=%s source_manifest=%s nginx_config_sha256=%s\n' \
  "$STAMP" "$status" "$SOURCE/source-manifest.sha256" "$(sha256sum "$PREFIX/conf/nginx.conf" | cut -d' ' -f1)"
# Cargo must have exited before this exact owner-scoped graceful cleanup.
set +e
bash "$SOURCE/tools/r14/cleanup.sh" > "$EVIDENCE/${STAMP}-cleanup.raw.txt" 2>&1
cleanup=$?
set -e
printf 'R14_CLEANUP exit=%s raw=%s\n' "$cleanup" "$EVIDENCE/${STAMP}-cleanup.raw.txt"
if [[ "$status" == 0 && "$cleanup" != 0 ]]; then status=$cleanup; fi
exit "$status"
