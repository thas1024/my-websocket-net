#!/usr/bin/env bash
# R15 **diagnostic-only** system-root probe. It does NOT stand in for the product.
#
# The ledger's external bound for R15 is 4 TLS-only attempts in total across the whole
# round, a failure counts, and none may be reset or deleted. Two were already spent by
# the earlier Task35 revision using this script, which drives `openssl s_client` — the
# **host's system trust store**, not the node's compiled public roots. Those two do not
# prove the product's default-public positive.
#
# The product-side handshake is therefore a different, env-required, `#[ignore]`d entry
# point in the tree:
#   cargo test -p wsnet-node --test r15_front -- --ignored public_https_context_tls_only_handshake
#   cargo test -p wsnet-node --test r15_front -- --ignored public_wss_context_tls_only_handshake
# which build the client from `wsnet_node::client_config` and
# `WsTransportFactory::client_config` respectively and write their own persistent
# receipt before connecting. **The remaining two attempts are reserved for the formal
# tester**; this script must not be used to spend them.
#
# This script is kept only as a diagnostic that the target is reachable at all, and it
# still refuses once the shared 4-receipt budget is exhausted.
set -uo pipefail

ROOT=/root/wsnet-r15-isolated-20261016
TOOLS="$ROOT/tools/r15"
EVID="$ROOT/evidence"
RECEIPTS="$EVID/public-attempts"

HOST=example.com
PORT=443
STAMP=$(date -u +%Y%m%dT%H%M%SZ)

mkdir -p "$RECEIPTS"

mode="${1:-}"
case "$mode" in
  https-context) LABEL="self-https-context" ;;
  wss-context)   LABEL="self-wss-context" ;;
  *) echo "usage: $0 <https-context|wss-context>"; exit 2 ;;
esac

# Non-resettable accounting: every prior receipt under this root is counted, and
# the two self attempts plus the two reserved formal attempts are the whole budget.
prior=$(ls -1 "$RECEIPTS"/*.receipt.txt 2>/dev/null | wc -l)
echo "public_attempts_already_recorded=$prior"
if [ "$prior" -ge 4 ]; then
  echo "REFUSE_PUBLIC_BUDGET_EXHAUSTED (4 attempts already recorded; a further attempt needs new user authorization)"
  exit 3
fi

RECEIPT="$RECEIPTS/$STAMP-$LABEL.receipt.txt"
RAW="$RECEIPTS/$STAMP-$LABEL.raw.txt"
{
  echo "label=$LABEL"
  echo "attempt_index=$((prior + 1))"
  echo "started_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host=$HOST port=$PORT"
  echo "scope=DNS+TCP+TLS only; no HTTP request, no WS frame, no application payload"
  echo "tool=openssl s_client (DIAGNOSTIC ONLY -- system trust store, not the node's compiled public roots)"
  echo "product_path=cargo test -p wsnet-node --test r15_front -- --ignored public_https_context_tls_only_handshake|public_wss_context_tls_only_handshake"
  echo "process_pid=$$"
} > "$RECEIPT"
echo "RECEIPT_WRITTEN $RECEIPT"

set +e
timeout 20 openssl s_client \
  -connect "$HOST:$PORT" \
  -servername "$HOST" \
  -verify_return_error \
  -brief \
  -no_ign_eof < /dev/null > "$RAW" 2>&1
status=$?
set -e
{
  echo "---"
  echo "finished_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "openssl_exit=$status"
  echo "raw_file=$RAW"
  echo "raw_sha256=$(sha256sum "$RAW" | awk '{print $1}')"
  echo "attempts_used_total=$((prior + 1))"
} >> "$RECEIPT"

echo "=== receipt ==="
cat "$RECEIPT"
echo "=== raw (tail) ==="
tail -25 "$RAW"
echo "PUBLIC_PROBE_DONE exit=$status"
