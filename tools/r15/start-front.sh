#!/usr/bin/env bash
# Renders the R15 nginx configuration, starts the isolated frontend, switches the
# certificate served by the one authorized TLS listener, and can refuse the WebSocket
# upgrade on that listener (the real WSS fault the fallback gate needs).
#
# Usage:
#   start-front.sh                 # render + start (valid certificate, WS proxied)
#   start-front.sh start           # same
#   start-front.sh cert <stem>     # serve leaf-<stem>.pem on the same TLS listener
#   start-front.sh fault <0|1>     # refuse (`1`) or proxy (`0`) `GET /ws` on the TLS listener
#
# Every nginx invocation carries its own owned prefix, error log and config file, and
# only ever signals the PID recorded in the owned pid file. Nothing here uses a system
# path, a system service, or a global reload. The certificate cases (valid,
# wrong-name, expired) are *sequential* on 127.0.0.1:18453: the previous owned master
# is quit and waited for, the state is updated, the front is started again, and the
# newly served leaf is read back with `openssl s_client` before this script succeeds.
# No second or third TLS port is involved.
set -euo pipefail

ROOT=/root/wsnet-r15-isolated-20261016
FRONT="$ROOT/frontend"
NGX="$FRONT/nginx-r15"
CONF="$NGX/conf/nginx.conf"
LOGS="$NGX/logs"
CERTS="$NGX/certs"
ACTIVE="$CERTS/active"
STATE="$NGX/conf/state"
PIDFILE="$LOGS/nginx.pid"
TOOLS="$ROOT/tools/r15"

HUB_PORT=18491
HTTP_PORT=18490
TLS_PORT=18453
SERVER_NAME=r15.wsnet.test
# The normal `/ws` handling: upgrade proxy to the same Hub as everything else.
WS_PROXY='proxy_pass http://wsnet_hub; proxy_http_version 1.1; proxy_set_header Host $host; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade; proxy_read_timeout 75s;'
# The fault: the TLS listener refuses the upgrade, while /m and /api/stream still proxy. This is
# a real front-side WebSocket outage, not a mock TLS layer.
WS_FAULT='return 502 "R15-WS-FAULT";'

NGINX="$FRONT/nginx"
[ -x "$NGINX" ] || NGINX=/root/wsnet-r14-isolated-20261015/tools/nginx-1.30.6/usr/sbin/nginx

[ -f "$TOOLS/nginx.conf.template" ] || { echo "REFUSE_NO_TEMPLATE"; exit 3; }
[ -s "$CERTS/leaf-valid-fullchain.pem" ] || { echo "REFUSE_NO_FIXTURE_PKI (run r15_certs first)"; exit 4; }

mkdir -p "$STATE" "$ACTIVE"

current_stem() {
  [ -f "$STATE/stem" ] && cat "$STATE/stem" || echo valid
}
current_fault() {
  [ -f "$STATE/ws-fault" ] && cat "$STATE/ws-fault" || echo 0
}

render() {
  local stem fault ws_body
  stem=$(current_stem)
  fault=$(current_fault)
  if [ "$fault" = "1" ]; then ws_body="$WS_FAULT"; else ws_body="$WS_PROXY"; fi
  # The generation counter makes every rendered configuration byte-unique. Without it,
  # switching only the certificate stem leaves the rendered file identical (the paths
  # are the same `certs/active/*`), and an nginx reload that finds no configuration
  # change can keep the previous worker and therefore the previous certificate.
  generation=$(cat "$NGX/conf/generation" 2>/dev/null || echo 0)
  generation=$((generation + 1))
  echo "$generation" > "$NGX/conf/generation"
  echo "rendering_conf stem=$stem ws_fault=$fault generation=$generation"
  sed \
    -e "s|{{HUB_PORT}}|$HUB_PORT|g" \
    -e "s|{{HTTP_PORT}}|$HTTP_PORT|g" \
    -e "s|{{TLS_PORT}}|$TLS_PORT|g" \
    -e "s|{{SERVER_NAME}}|$SERVER_NAME|g" \
    -e "s|{{ACTIVE_CERT}}|$ACTIVE/fullchain.pem|g" \
    -e "s|{{ACTIVE_KEY}}|$ACTIVE/key.pem|g" \
    -e "s|{{TLS_WS_BODY}}|$ws_body|g" \
    -e "s|{{R15_GENERATION}}|$generation|g" \
    "$TOOLS/nginx.conf.template" > "$CONF.r15new"
  chmod 600 "$CONF.r15new"
  # Move into place atomically: nginx must never read a half-written configuration.
  mv -f "$CONF.r15new" "$CONF"
  sha256sum "$CONF"
}

running_pid() {
  [ -f "$PIDFILE" ] || return 1
  local pid
  pid=$(cat "$PIDFILE" 2>/dev/null) || return 1
  [ -n "$pid" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  echo "$pid"
}

stop_owned() {
  local pid
  if pid=$(running_pid); then
    echo "stopping_owned_pid=$pid"
    "$NGINX" -p "$NGX/" -e "$LOGS/error.log" -c "$CONF" -s quit 2>&1 || kill -QUIT "$pid" 2>/dev/null || true
    for _ in $(seq 1 40); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.25
    done
    if kill -0 "$pid" 2>/dev/null; then
      echo "QUIT_TIMED_OUT_TERM pid=$pid"
      kill -TERM "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
    fi
    kill -0 "$pid" 2>/dev/null && { echo "REFUSE_PID_STILL_ALIVE pid=$pid"; exit 6; }
    echo "owned_pid_stopped=$pid"
  else
    echo "no_owned_master_running"
  fi
  for _ in $(seq 1 20); do
    if ! ss -ltn "sport = :$TLS_PORT" | grep -q LISTEN; then return 0; fi
    sleep 0.25
  done
  echo "REFUSE_TLS_PORT_STILL_LISTENING $TLS_PORT"
  exit 7
}

start_owned() {
  echo "=== nginx -t with the owned prefix ==="
  if ! "$NGINX" -p "$NGX/" -e "$LOGS/error.log" -c "$CONF" -t 2>&1; then
    echo "nginx_t_exit=1"
    exit 5
  fi
  echo "nginx_t_exit=0"
  echo "=== start (own prefix, own pid file) ==="
  "$NGINX" -p "$NGX/" -e "$LOGS/error.log" -c "$CONF"
  sleep 1
  local pid
  pid=$(cat "$PIDFILE")
  echo "nginx_pid=$pid"
  ps -o pid,ppid,user,etime,cmd -p "$pid" || { echo "REFUSE_NGINX_DIED"; tail -20 "$LOGS/error.log"; exit 6; }
}

# Applies a state change with a **reload scoped to the owned prefix**.
#
# The master keeps running, so the plain-HTTP and TLS listeners never disappear and a
# gate can never mistake a stopped front for a carrier fault. `worker_shutdown_timeout`
# in the rendered configuration bounds how long the previous worker may keep a live
# WebSocket, which is what makes a fault switch deterministic rather than dependent on
# the client closing first. Only the owned pid file's master is signalled, and only
# through `-s reload` on this prefix.
reload_owned() {
  local pid
  if pid=$(running_pid); then
    echo "reloading_owned_master=$pid"
    "$NGINX" -p "$NGX/" -e "$LOGS/error.log" -c "$CONF" -s reload 2>&1 || { echo "REFUSE_RELOAD_FAILED pid=$pid"; exit 6; }
  else
    start_owned
  fi
}

# Waits until the front answers a fresh TLS handshake with the requested leaf.
wait_for_leaf() {
  local want="$1" got=""
  for _ in $(seq 1 40); do
    got=$(served_fingerprint || true)
    [ "$got" = "$want" ] && break
    sleep 0.25
  done
  echo "$got"
}

fingerprint_of() {
  openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/^.*=//'
}

served_fingerprint() {
  openssl s_client -connect "127.0.0.1:$TLS_PORT" -servername "$SERVER_NAME" -showcerts </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}

apply() {
  local stem want
  stem=$(current_stem)
  case "$stem" in
    valid|wrong-name|expired) ;;
    *) echo "REFUSE_UNKNOWN_CERT_STEM $stem"; exit 8 ;;
  esac
  local chain="$CERTS/leaf-$stem-fullchain.pem" key="$CERTS/leaf-$stem.key" leaf="$CERTS/leaf-$stem.pem"
  [ -s "$chain" ] && [ -s "$key" ] && [ -s "$leaf" ] || { echo "REFUSE_NO_CERT_STEM $stem"; exit 4; }
  # Install the requested chain with an atomic rename: a `cp` in place would expose a
  # truncated chain to a worker that reads the file during a reload.
  cp -f "$chain" "$ACTIVE/.fullchain.new"
  cp -f "$key" "$ACTIVE/.key.new"
  chmod 600 "$ACTIVE/.key.new"
  mv -f "$ACTIVE/.fullchain.new" "$ACTIVE/fullchain.pem"
  mv -f "$ACTIVE/.key.new" "$ACTIVE/key.pem"
  want=$(fingerprint_of "$leaf")
  echo "active_cert_stem=$stem leaf_sha256=$want ws_fault=$(current_fault)"

  render
  reload_owned

  # Bounded read-back: the listener must really present the requested leaf before the
  # caller dials it. The client's own refusal error is the *gate*; this is the check
  # that the switch itself happened.
  local got
  got=$(wait_for_leaf "$want")
  echo "served_leaf_sha256=$got"
  if [ "$got" != "$want" ]; then
    echo "RETRY_SERVED_CERT_MISMATCH want=$want got=$got"
    # A reload that raced the previous one can leave the old worker in place. One more
    # reload on a freshly rendered configuration, then a bounded full restart of the
    # owned master, is the deterministic fallback. Both keep the same single listener.
    render >/dev/null
    reload_owned
    got=$(wait_for_leaf "$want")
    echo "served_leaf_sha256_retry=$got"
  fi
  if [ "$got" != "$want" ]; then
    echo "RETRY_WITH_OWNED_RESTART"
    stop_owned
    start_owned
    got=$(wait_for_leaf "$want")
    echo "served_leaf_sha256_restart=$got"
  fi
  if [ "$got" != "$want" ]; then
    echo "REFUSE_SERVED_CERT_MISMATCH want=$want got=$got"
    tail -10 "$LOGS/error.log"
    exit 9
  fi
  # The WS handling is a config property, so this is checkable without guessing: the
  # rendered file must contain the fault text exactly when the state says so.
  if [ "$(current_fault)" = "1" ]; then
    grep -q 'R15-WS-FAULT' "$CONF" || { echo "REFUSE_WS_FAULT_NOT_RENDERED"; exit 10; }
    echo "ws_fault_active=1"
  else
    ! grep -q 'R15-WS-FAULT' "$CONF" || { echo "REFUSE_WS_FAULT_STILL_RENDERED"; exit 10; }
    echo "ws_fault_active=0"
  fi
  echo "FRONT_APPLY_OK stem=$stem"
}

mode="${1:-start}"
case "$mode" in
  start)
    echo valid > "$STATE/stem"
    echo 0 > "$STATE/ws-fault"
    apply
    ;;
  cert)
    [ $# -eq 2 ] || { echo "usage: start-front.sh cert <valid|wrong-name|expired>"; exit 2; }
    echo "$2" > "$STATE/stem"
    apply
    ;;
  fault)
    [ $# -eq 2 ] || { echo "usage: start-front.sh fault <0|1>"; exit 2; }
    case "$2" in
      0|1) ;;
      *) echo "REFUSE_BAD_FAULT_ARG $2"; exit 2 ;;
    esac
    echo "$2" > "$STATE/ws-fault"
    apply
    ;;
  *)
    echo "usage: start-front.sh [start|cert <stem>|fault <0|1>]" >&2
    exit 2
    ;;
esac

echo "=== listening sockets owned by this prefix ==="
ss -ltnp | grep -E ":($HUB_PORT|$HTTP_PORT|$TLS_PORT)" || true
echo "FRONT_STARTED"
