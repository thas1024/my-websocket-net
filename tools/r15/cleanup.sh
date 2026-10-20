#!/usr/bin/env bash
# Stops the isolated R15 frontend and proves the three pinned ports are free.
#
# Only the PID recorded in the owned pid file is signalled, and it is waited for
# until it is really gone. Residual artifacts (logs, the access log, the pid file
# history, certificates) are kept as evidence; nothing under the R14 root is
# touched, and no old source, key or nonce is deleted.
set -uo pipefail

ROOT=/root/wsnet-r15-isolated-20261016
FRONT="$ROOT/frontend"
NGX="$FRONT/nginx-r15"
LOGS="$NGX/logs"
PIDFILE="$LOGS/nginx.pid"
NGINX="$FRONT/nginx"
[ -x "$NGINX" ] || NGINX=/root/wsnet-r14-isolated-20261015/tools/nginx-1.30.6/usr/sbin/nginx

for port in 18490 18453 18491; do
  echo "port_$port=$(ss -ltn "sport = :$port" | grep -c LISTEN)"
done

if [ -f "$PIDFILE" ]; then
  PID=$(cat "$PIDFILE")
  echo "nginx_pid_file=$PID"
  if kill -0 "$PID" 2>/dev/null; then
    # `-s quit` is graceful and prefix-scoped; the master reaps its workers.
    "$NGINX" -p "$NGX/" -e "$LOGS/error.log" -c "$NGX/conf/nginx.conf" -s quit 2>&1 || kill -QUIT "$PID"
    for i in $(seq 1 40); do
      kill -0 "$PID" 2>/dev/null || break
      sleep 0.25
    done
    if kill -0 "$PID" 2>/dev/null; then
      echo "QUIT_TIMED_OUT_TERM pid=$PID"
      kill -TERM "$PID" 2>/dev/null || true
      for i in $(seq 1 20); do kill -0 "$PID" 2>/dev/null || break; sleep 0.25; done
    fi
    if kill -0 "$PID" 2>/dev/null; then
      echo "STILL_ALIVE_AFTER_TERM pid=$PID"
    else
      echo "nginx_reaped pid=$PID"
    fi
  else
    echo "nginx_not_running pid=$PID"
  fi
  # Kept as evidence: the pid file itself, with the exit recorded next to it.
  mv "$PIDFILE" "$LOGS/nginx.pid.stopped.$(date -u +%Y%m%dT%H%M%SZ)" 2>/dev/null || true
else
  echo "no_pid_file"
fi

echo "=== residual nginx processes (must be none) ==="
pgrep -af "nginx" | grep -v grep || echo "none"
echo "=== residual cargo/rustc (must be none) ==="
pgrep -af "cargo|rustc" | grep -v grep || echo "none"
echo "=== final port state (0 = free) ==="
for port in 18490 18453 18491; do
  count=$(ss -ltn "sport = :$port" | grep -c LISTEN || true)
  echo "port_$port=$count"
done
echo "CLEANUP_DONE"
