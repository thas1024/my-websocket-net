#!/usr/bin/env bash
# Deploys the isolated R15 frontend under the one root this task owns.
#
#   /root/wsnet-r15-isolated-20261016
#
# Read-only reuse from R14 (explicitly authorized): the already-verified official
# nginx 1.30.6 binary is *linked*, never copied and never modified, and its R14
# SHA-256 is re-verified here before anything starts. Nothing else under the R14
# root is read — not its private keys, not its nonce store, not its business
# configuration, not its source trees.
#
# This script never installs a package, reloads a system service, writes a global
# trust store, or touches /root/wsnet*.
set -euo pipefail

ROOT=/root/wsnet-r15-isolated-20261016
FRONT="$ROOT/frontend"
NGX="$FRONT/nginx-r15"
CONF="$NGX/conf"
LOGS="$NGX/logs"
CERTS="$NGX/certs"
R14_NGINX_ROOT=/root/wsnet-r14-isolated-20261015/tools/nginx-1.30.6
R14_NGINX_BIN="$R14_NGINX_ROOT/usr/sbin/nginx"
# From the frozen R14 code index; re-verified here so a replaced binary is caught.
R14_NGINX_SHA=00e4114d5c7109e02eded67f90afd5b1d294ea584c9b65cb9e2644ce65f4394a

HUB_PORT=18491
HTTP_PORT=18490
TLS_PORT=18453
SERVER_NAME=r15.wsnet.test

echo "=== refuse to take over anything that is running ==="
# The certificate generator legitimately creates `<frontend>/nginx-r15/certs`
# before this runs, so the prefix directory itself is not the conflict condition.
# The conflict condition is a front that is *already running* out of this prefix,
# or a live process on one of the three authorized ports: either one is someone
# else's deployment and this script must not touch it.
if [ -f "$LOGS/nginx.pid" ] && kill -0 "$(cat "$LOGS/nginx.pid" 2>/dev/null)" 2>/dev/null; then
  echo "REFUSE_NGINX_RUNNING pid=$(cat "$LOGS/nginx.pid")"
  exit 3
fi
for port in "$HUB_PORT" "$HTTP_PORT" "$TLS_PORT"; do
  if ss -ltn "sport = :$port" | grep -q LISTEN; then
    echo "REFUSE_PORT_IN_USE $port"
    exit 4
  fi
done

echo "=== verify the read-only R14 nginx binary by SHA ==="
got=$(sha256sum "$R14_NGINX_BIN" | awk '{print $1}')
[ "$got" = "$R14_NGINX_SHA" ] || { echo "REFUSE_NGINX_SHA want=$R14_NGINX_SHA got=$got"; exit 5; }
echo "nginx_sha=$got"
# `head` closes the pipe early, which nginx reports as SIGPIPE; `|| true` keeps that
# from being mistaken for a failed version check.
"$R14_NGINX_BIN" -V 2>&1 | head -2 || true

echo "=== create the owned frontend prefix ==="
mkdir -p "$CONF" "$LOGS" "$CERTS" "$CERTS/active" "$FRONT/run"
chmod 700 "$FRONT"
# A link, not a copy: the R14 binary stays exactly where R14 left it and remains
# the single verified artifact both rounds use. Re-created on every deploy so the
# link always points at the artifact whose SHA was just verified.
ln -sfn "$R14_NGINX_BIN" "$FRONT/nginx"

echo "=== environment facts ==="
uname -a
awk '/MemAvailable/{print "mem_available_kib="$2}' /proc/meminfo
df -Pk "$ROOT" | awk 'NR==2{print "disk_avail_kib="$4}'
ls -ld "$ROOT" "$FRONT" "$NGX" "$CONF" "$LOGS" "$CERTS" "$CERTS/active"
echo "DEPLOY_PREFIX_OK"
