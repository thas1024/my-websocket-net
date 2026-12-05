#!/usr/bin/env python3
"""Derive R11 capture runners from the decision-b originals.

Only output/backup paths and the h2 gate filename (decisionb copy is gone;
web/e2e/test-camo-h2-evidence.cjs is byte-equivalent in logic) are changed.
No gate, assertion, threshold, or timeout is touched. Raw evidence stays put.
"""
from pathlib import Path

ROOT = Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
OUT = ROOT / "tmp/r11-work"
OUT.mkdir(parents=True, exist_ok=True)


def derive(src_rel, dst_rel, pairs):
    raw = (ROOT / src_rel).read_bytes()
    text = raw.decode("utf-8")
    for old, new in pairs:
        n = text.count(old)
        assert n == 1, (src_rel, old, n)
        text = text.replace(old, new, 1)
    # decode()/encode() round-trips the original CRLF verbatim; replacements
    # are single-line strings with no newlines, so line endings stay intact.
    data = text.encode("utf-8")
    assert data.count(b"\r\r\n") == 0, "double-CR introduced"
    (ROOT / dst_rel).write_bytes(data)
    print("WROTE", dst_rel, "bytes", len(data),
          "CRLF", data.count(b"\r\n"))


derive(
    "tmp/decision-b-20261124/run-sni-main.sh",
    "tmp/r11-work/run-sni-main.sh",
    [
        ('OUT="$ROOT/tmp/decision-b-20261124/sni-main"',
         'OUT="$ROOT/tmp/r11-work/sni-main"'),
    ],
)

derive(
    "tmp/decision-b-20261124/run-realdomain-safe.py",
    "tmp/r11-work/run-realdomain-safe.py",
    [
        ('OUT = ROOT / "tmp/decision-b-20261124/realdomain-final"',
         'OUT = ROOT / "tmp/r11-work/realdomain-final"'),
        ('BACKUP = ROOT / "tmp/decision-b-20261124/hosts-rd.backup.bin"',
         'BACKUP = ROOT / "tmp/r11-work/hosts-rd.backup.bin"'),
    ],
)

derive(
    "tmp/decision-b-20261124/run-h2-front-safe.py",
    "tmp/r11-work/run-h2-front-safe.py",
    [
        ('OUT = ROOT / "tmp/decision-b-20261124/h2-front"',
         'OUT = ROOT / "tmp/r11-work/h2-front"'),
        ('BACKUP = ROOT / "tmp/decision-b-20261124/h2-front-hosts.backup.bin"',
         'BACKUP = ROOT / "tmp/r11-work/h2-front-hosts.backup.bin"'),
        ('command = ["node", "web/e2e/test-camo-h2-evidence-decisionb.cjs"]',
         'command = ["node", "web/e2e/test-camo-h2-evidence.cjs"]'),
    ],
)
print("done")
