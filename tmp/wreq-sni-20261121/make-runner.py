#!/usr/bin/env python3
"""Build an evidence-only camo runner that connects by DNS name (localhost).

The production gate is left byte-identical. This generator reads the backed-up
gate source and makes exactly two surgical substitutions:
  1. client server URL 127.0.0.1 -> localhost  (so BoringSSL emits SNI)
  2. TCP tee listens on dual-stack (so localhost's ::1 is reachable)
No assertion, threshold, timeout or verdict logic is touched.
"""
import hashlib
import pathlib

ROOT = pathlib.Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
SRC = ROOT / "tmp/wreq-final-20261117/test-camo-regression.cjs.orig"
OUT = ROOT / "web/e2e/test-camo-sni-evidence.cjs"
EVIDENCE = ROOT / "tmp/wreq-sni-20261121/test-camo-sni-evidence.cjs"

src = SRC.read_text(encoding="utf-8")

old_url = 'url = "https://127.0.0.1:${mitm.port}"'
new_url = 'url = "https://localhost:${mitm.port}"'
assert src.count(old_url) == 1, ("url anchor", src.count(old_url))
src = src.replace(old_url, new_url)

old_listen = "tee.listen(0, '127.0.0.1', () => {"
new_listen = "tee.listen(0, () => {"
assert src.count(old_listen) == 1, ("listen anchor", src.count(old_listen))
src = src.replace(old_listen, new_listen)

# Mark provenance at the top without altering behaviour.
header = (
    "// EVIDENCE-ONLY runner generated 2026-11-21 from the backed-up gate;\n"
    "// only URL host and tee listen were changed. NOT the production gate.\n"
)
src = header + src

OUT.write_text(src, encoding="utf-8", newline="\n")
EVIDENCE.write_text(src, encoding="utf-8", newline="\n")
print("src_sha256", hashlib.sha256(SRC.read_bytes()).hexdigest())
print("runner_sha256", hashlib.sha256(OUT.read_bytes()).hexdigest())
print("substitutions: url=1, listen=1, header added")
