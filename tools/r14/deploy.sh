#!/usr/bin/env bash
# Deploy only the R14 nginx instance below its marker-owned isolated root.
set -Eeuo pipefail
umask 077
ROOT=/root/wsnet-r14-isolated-20261015
OWNER='owner=R14-task29-codex-oneapi-gpt-6-luna'
PORT_HTTP=18480 PORT_TLS=18443 PORT_HUB=18481
[[ "$(id -u)" == 0 ]] || { echo 'must run as root inside the authorized isolated host' >&2; exit 20; }
[[ -d "$ROOT" && ! -L "$ROOT" ]] || { echo 'isolated root missing or symlinked' >&2; exit 21; }
[[ "$(realpath -e -- "$ROOT")" == "$ROOT" ]] || { echo 'isolated root canonical path mismatch' >&2; exit 22; }
[[ "$(head -n1 "$ROOT/.r14-owner-marker")" == "$OWNER" ]] || { echo 'owner marker mismatch' >&2; exit 23; }
[[ "$(stat -c '%a' "$ROOT")" == 700 ]] || { echo 'isolated root mode is not 0700' >&2; exit 24; }
PREFIX="$ROOT/frontend/nginx-r14"
BIN="$ROOT/tools/nginx-1.30.6/usr/sbin/nginx"
TEMPLATE="$ROOT/source/tools/r14/nginx.conf.template"
for p in "$PREFIX" "$BIN" "$TEMPLATE"; do [[ -e "$p" && ! -L "$p" ]] || { echo "required owned input missing: $p" >&2; exit 25; }; done
for p in conf logs certs logs/client_temp logs/proxy_temp logs/fastcgi_temp logs/uwsgi_temp logs/scgi_temp; do
  [[ ! -L "$PREFIX/$p" ]] || { echo "prefix component must not be a symlink: $PREFIX/$p" >&2; exit 25; }
done
[[ -x "$BIN" ]] || { echo 'owned nginx binary is not executable' >&2; exit 26; }
for p in "$PORT_HTTP" "$PORT_TLS" "$PORT_HUB"; do
  if ss -H -ltn "sport = :$p" | grep -q .; then echo "authorized port $p is occupied" >&2; exit 27; fi
done
mkdir -p "$PREFIX"/{conf,logs,certs,logs/client_temp,logs/proxy_temp,logs/fastcgi_temp,logs/uwsgi_temp,logs/scgi_temp}
chmod 700 "$PREFIX" "$PREFIX/certs"
CERT="$PREFIX/certs/localhost-server.crt" KEY="$PREFIX/certs/localhost-server.key"
CA_CERT="$PREFIX/certs/localhost-ca.crt" CA_KEY="$PREFIX/certs/localhost-ca.key"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
VERSION_RAW="$PREFIX/logs/r14-version-$STAMP.raw.txt"
CONFIG_RAW="$PREFIX/logs/r14-config-test-$STAMP.raw.txt"
for p in "$CERT" "$KEY" "$CA_CERT" "$CA_KEY"; do
  [[ ! -L "$p" ]] || { echo "certificate path must not be a symlink: $p" >&2; exit 28; }
done
if [[ ! -e "$CERT" && ! -e "$KEY" && ! -e "$CA_CERT" && ! -e "$CA_KEY" ]]; then
  command -v openssl >/dev/null || { echo 'openssl CLI unavailable; cannot create scoped test certificate without installing packages' >&2; exit 28; }
  CSR="$PREFIX/certs/localhost-server.csr"
  EXT="$PREFIX/certs/localhost-server.ext"
  for p in "$CSR" "$EXT"; do [[ ! -e "$p" && ! -L "$p" ]] || { echo "refusing to overwrite existing certificate-generation artifact: $p" >&2; exit 28; }; done
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 2 \
    -keyout "$CA_KEY" -out "$CA_CERT" -subj '/CN=R14 isolated test CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
  openssl req -new -newkey rsa:2048 -sha256 -nodes \
    -keyout "$KEY" -out "$CSR" -subj '/CN=localhost' >/dev/null 2>&1
  cat > "$EXT" <<'CERT_EXTENSIONS'
[ server_cert ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
CERT_EXTENSIONS
  openssl x509 -req -in "$CSR" -CA "$CA_CERT" -CAkey "$CA_KEY" -set_serial 1 \
    -days 2 -sha256 -extfile "$EXT" -extensions server_cert -out "$CERT" >/dev/null 2>&1
  rm -- "$CSR" "$EXT"
  chmod 600 "$CA_KEY" "$KEY"; chmod 644 "$CA_CERT" "$CERT"
elif [[ ! -f "$CERT" || ! -f "$KEY" || ! -s "$CERT" || ! -f "$CA_CERT" || ! -s "$CA_CERT" || ! -f "$CA_KEY" || ! -s "$CA_KEY" ]]; then
  echo 'existing isolated CA/server certificate set is incomplete; refusing overwrite or deletion' >&2
  exit 28
fi
TMP_CONFIG="$PREFIX/conf/nginx.conf.r14-$STAMP.tmp"
for p in "$TMP_CONFIG" "$VERSION_RAW" "$CONFIG_RAW" "$PREFIX/logs/nginx.pid"; do
  [[ ! -e "$p" && ! -L "$p" ]] || { echo "refusing to overwrite existing deploy artifact: $p" >&2; exit 28; }
done
[[ "$(realpath -e -- "$PREFIX")" == "$PREFIX" ]] || { echo 'prefix canonical path mismatch' >&2; exit 29; }
sed -e "s#{{HTTP_PORT}}#$PORT_HTTP#g" \
    -e "s#{{TLS_PORT}}#$PORT_TLS#g" \
    -e "s#{{HUB_PORT}}#$PORT_HUB#g" \
    -e "s#{{TLS_CERT}}#$CERT#g" \
    -e "s#{{TLS_KEY}}#$KEY#g" "$TEMPLATE" > "$TMP_CONFIG"
chmod 600 "$TMP_CONFIG"
if [[ -e "$PREFIX/conf/nginx.conf" || -L "$PREFIX/conf/nginx.conf" ]]; then
  [[ -f "$PREFIX/conf/nginx.conf" && ! -L "$PREFIX/conf/nginx.conf" ]] || { echo 'existing nginx config is not a regular file' >&2; exit 29; }
  if cmp -s -- "$TMP_CONFIG" "$PREFIX/conf/nginx.conf"; then
    rm -- "$TMP_CONFIG"
  elif CURRENT_CONFIG_SHA=$(sha256sum "$PREFIX/conf/nginx.conf" | cut -d' ' -f1) && [[ "$CURRENT_CONFIG_SHA" == 'd88580c45c8f812589d849f6d1ba0c7f577a01af841882b39acd077565cd8960' || "$CURRENT_CONFIG_SHA" == '4a11555b8218d9d894ec3c74b1f435364f0fba6487311fb32671877c4f8c6b14' || "$CURRENT_CONFIG_SHA" == 'a8d63ed5dcac2c8cd8b5e049d818ec99714e9e12a9791b19b0746bad3740f3d6' ]]; then
    # Migrate only exact known prior R14 fixture configs, preserving and verifying all bytes first.
    # a8d63ed5... is the render recorded as current in r14-code-index.json before this batch; every
    # other hash still refuses overwrite.
    PREIMAGE="$ROOT/evidence/nginx-conf-preimage-$STAMP.conf"
    [[ -d "$ROOT/evidence" && ! -L "$ROOT/evidence" && ! -e "$PREIMAGE" && ! -L "$PREIMAGE" ]] || { echo 'config preimage destination is unsafe or already exists' >&2; exit 29; }
    cp -a -- "$PREFIX/conf/nginx.conf" "$PREIMAGE"
    [[ "$(sha256sum "$PREIMAGE" | cut -d' ' -f1)" == "$CURRENT_CONFIG_SHA" ]] || { echo 'config preimage verification failed' >&2; exit 29; }
    mv -- "$TMP_CONFIG" "$PREFIX/conf/nginx.conf"
  else
    echo 'existing nginx config differs from both current and exact known prior R14 fixture configs; refusing overwrite' >&2
    exit 29
  fi
else
  mv -- "$TMP_CONFIG" "$PREFIX/conf/nginx.conf"
fi
"$BIN" -V -p "$PREFIX/" -e "$PREFIX/logs/nginx-error.log" 2>"$VERSION_RAW"
"$BIN" -t -p "$PREFIX/" -e "$PREFIX/logs/nginx-error.log" -c "$PREFIX/conf/nginx.conf" >"$CONFIG_RAW" 2>&1
# This nginx build's -t leaves a zero-byte pid file; remove only that exact test artifact before launch.
if [[ -e "$PREFIX/logs/nginx.pid" ]]; then
  [[ -f "$PREFIX/logs/nginx.pid" && ! -L "$PREFIX/logs/nginx.pid" && ! -s "$PREFIX/logs/nginx.pid" ]] || { echo 'nginx -t left an unexpected nonempty/linked PID file' >&2; exit 30; }
  rm -- "$PREFIX/logs/nginx.pid"
fi
"$BIN" -p "$PREFIX/" -e "$PREFIX/logs/nginx-error.log" -c "$PREFIX/conf/nginx.conf"
for attempt in $(seq 1 100); do [[ -s "$PREFIX/logs/nginx.pid" ]] && break; sleep 0.1; done
[[ -s "$PREFIX/logs/nginx.pid" ]] || { echo 'nginx did not publish owned PID' >&2; exit 30; }
PID=$(<"$PREFIX/logs/nginx.pid")
[[ "$PID" =~ ^[0-9]+$ && -e "/proc/$PID/exe" ]] || { echo 'invalid owned master PID' >&2; exit 31; }
[[ "$(realpath -e -- "/proc/$PID/exe")" == "$(realpath -e -- "$BIN")" ]] || { echo 'master executable is not the pinned owned binary' >&2; exit 32; }
printf 'R14_DEPLOY_OK pid=%s prefix=%s config_sha256=%s cert_sha256=%s\n' "$PID" "$PREFIX" "$(sha256sum "$PREFIX/conf/nginx.conf" | cut -d' ' -f1)" "$(sha256sum "$CERT" | cut -d' ' -f1)"
ss -H -ltn "sport = :$PORT_HTTP or sport = :$PORT_TLS or sport = :$PORT_HUB"
