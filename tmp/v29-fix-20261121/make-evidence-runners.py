#!/usr/bin/env python3
from pathlib import Path

ROOT = Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
OUTDIR = ROOT / "tmp/v29-fix-20261121"


def copy_replace(src_rel, dst_rel, pairs):
    text = (ROOT / src_rel).read_text(encoding="utf-8")
    for old, new in pairs:
        assert text.count(old) == 1, (src_rel, old)
        text = text.replace(old, new, 1)
    (ROOT / dst_rel).write_text(text, encoding="utf-8")


copy_replace(
    "tmp/wreq-sni-20261121/run-realdomain-safe.py",
    "tmp/v29-fix-20261121/run-realdomain-safe.py",
    [
        ('OUT = ROOT / "tmp/wreq-sni-20261121/realdomain-final"',
         'OUT = ROOT / "tmp/v29-fix-20261121/realdomain-final"'),
        ('BACKUP = ROOT / "tmp/wreq-sni-20261121/hosts.backup.bin"',
         'BACKUP = ROOT / "tmp/v29-fix-20261121/hosts.backup.bin"'),
    ],
)

copy_replace(
    "tmp/wreq-sni-20261121/run-h2-front-safe.py",
    "tmp/v29-fix-20261121/run-h2-front-safe.py",
    [
        ('OUT = ROOT / "tmp/wreq-sni-20261121/h2-front"',
         'OUT = ROOT / "tmp/v29-fix-20261121/h2-front"'),
        ('BACKUP = ROOT / "tmp/wreq-sni-20261121/h2-front-hosts.backup.bin"',
         'BACKUP = ROOT / "tmp/v29-fix-20261121/h2-front-hosts.backup.bin"'),
    ],
)

camo = """#!/usr/bin/env bash
# Main full-table capture after the V2-9 fix: IP camo preserves H1 host-first.
set -u
ROOT="/c/Users/Administrator/Desktop/workspace/my-websocket-net"
OUT="$ROOT/tmp/v29-fix-20261121/camo-final"
mkdir -p "$OUT/export"
cd "$ROOT" || exit 90
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
export NO_PROXY='*'
export no_proxy='*'
export CAMO_SECS=120
export CAMO_DUMP=1
export CAMO_EXPORT_DIR="$OUT/export"
node web/e2e/test-camo-regression.cjs --capture-profile=idle > "$OUT/gate.log" 2>&1
code=$?
printf '%s\\n' "$code" > "$OUT/gate.exit"
echo "CAMO_MAIN_GATE_EXIT $code"
exit "$code"
"""
(OUTDIR / "run-camo-main.sh").write_text(camo, encoding="utf-8")
print("evidence runners written")
