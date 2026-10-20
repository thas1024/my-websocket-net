#!/usr/bin/env bash
# Stop only the nginx instance proven to belong to the R14 isolated prefix.
set -Eeuo pipefail
ROOT=/root/wsnet-r14-isolated-20261015
OWNER='owner=R14-task29-codex-oneapi-gpt-6-luna'
PREFIX="$ROOT/frontend/nginx-r14"
BIN="$ROOT/tools/nginx-1.30.6/usr/sbin/nginx"
[[ "$(id -u)" == 0 ]] || { echo 'must run as root inside the authorized isolated host' >&2; exit 20; }
[[ -d "$ROOT" && ! -L "$ROOT" && "$(realpath -e -- "$ROOT")" == "$ROOT" ]] || { echo 'isolated root path missing, linked, or noncanonical' >&2; exit 21; }
[[ "$(head -n1 "$ROOT/.r14-owner-marker")" == "$OWNER" ]] || { echo 'owner marker mismatch' >&2; exit 22; }
[[ -d "$PREFIX" && ! -L "$PREFIX" && "$(realpath -e -- "$PREFIX")" == "$PREFIX" ]] || { echo 'owned nginx prefix missing, linked, or noncanonical' >&2; exit 23; }
[[ -f "$PREFIX/logs/nginx.pid" && ! -L "$PREFIX/logs/nginx.pid" ]] || { echo 'owned nginx PID file missing or linked' >&2; exit 24; }
[[ -x "$BIN" && -f "$PREFIX/conf/nginx.conf" && ! -L "$PREFIX/conf/nginx.conf" ]] || { echo 'owned binary/config unavailable' >&2; exit 25; }
PID=$(<"$PREFIX/logs/nginx.pid")
[[ "$PID" =~ ^[0-9]+$ ]] || { echo 'malformed PID file' >&2; exit 26; }
if [[ -e "/proc/$PID/exe" ]]; then
  [[ "$(realpath -e -- "/proc/$PID/exe")" == "$(realpath -e -- "$BIN")" ]] || { echo 'PID executable does not match owned nginx binary; refusing signal' >&2; exit 27; }
  ARGS=$(tr '\0' ' ' <"/proc/$PID/cmdline")
  [[ "$ARGS" == *"-p $PREFIX/"* && "$ARGS" == *"-c $PREFIX/conf/nginx.conf"* ]] || { echo 'PID command line does not identify this owned prefix/config' >&2; exit 28; }
  mapfile -t CHILD_PIDS < <(pgrep -P "$PID" || true)
  "$BIN" -p "$PREFIX/" -e "$PREFIX/logs/nginx-error.log" -c "$PREFIX/conf/nginx.conf" -s quit
  stopped=0
  for attempt in $(seq 1 200); do
    if [[ ! -e "/proc/$PID/exe" ]]; then stopped=1; break; fi
    sleep 0.1
  done
  [[ "$stopped" == 1 ]] || { echo "owned nginx PID $PID did not exit within bounded graceful wait; no unrelated PID was signalled" >&2; exit 29; }
  for child in "${CHILD_PIDS[@]}"; do
    [[ ! -e "/proc/$child/exe" ]] || { echo "owned nginx worker PID $child remains after graceful master exit" >&2; exit 29; }
  done
else
  echo 'owned master PID already absent; checking only the authorized ports'
fi
for p in 18480 18443 18481; do
  listeners=$(ss -H -ltn "sport = :$p" || true)
  [[ -z "$listeners" ]] || { echo "authorized port $p still has a listener: $listeners" >&2; exit 30; }
done
[[ ! -e "/proc/$PID/exe" ]] || { echo 'owned master process remains' >&2; exit 31; }
printf 'R14_CLEANUP_OK prior_master_pid=%s owned_nginx_pid=0 ports_18480_18443_18481=0\n' "$PID"
