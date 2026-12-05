#!/usr/bin/env python3
"""Build a DNS-name camo runner using a SAN certificate for wsnet.thas.cc.

Two surgical changes from the backed-up production gate:
  1. server cert/key -> generated wsnet.thas.cc cert (signed by camo CA)
  2. client URL host 127.0.0.1 -> wsnet.thas.cc; tee listens dual-stack
No assertion, threshold, timeout or verdict logic is touched.
"""
import hashlib
import pathlib

ROOT = pathlib.Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
SRC = ROOT / "tmp/wreq-final-20261117/test-camo-regression.cjs.orig"
OUT = ROOT / "web/e2e/test-camo-realdomain-evidence.cjs"
EVIDENCE = ROOT / "tmp/wreq-sni-20261121/test-camo-realdomain-evidence.cjs"
CERT = ROOT / "web/e2e/camo-wsnet-thas-cc.pem"
KEY = ROOT / "web/e2e/camo-wsnet-thas-cc.key"

src = SRC.read_text(encoding="utf-8")

# Point the TLS terminator at the wsnet.thas.cc SAN cert (same camo CA).
old_cert = "key: fs.readFileSync(path.join(__dirname, 'camo-server.key')),\n      cert: fs.readFileSync(path.join(__dirname, 'camo-server.pem')),"
new_cert = f"key: fs.readFileSync(path.join(__dirname, '{KEY.name}')),\n      cert: fs.readFileSync(path.join(__dirname, '{CERT.name}')),"
assert src.count(old_cert) == 1, ("cert anchor", src.count(old_cert))
src = src.replace(old_cert, new_cert)

old_url = 'url = "https://127.0.0.1:${mitm.port}"'
new_url = 'url = "https://wsnet.thas.cc:${mitm.port}"'
assert src.count(old_url) == 1, ("url anchor", src.count(old_url))
src = src.replace(old_url, new_url)

old_listen = "tee.listen(0, '127.0.0.1', () => {"
new_listen = "tee.listen(0, () => {"
assert src.count(old_listen) == 1, ("listen anchor", src.count(old_listen))
src = src.replace(old_listen, new_listen)

header = (
    "// EVIDENCE-ONLY runner generated 2026-11-21 (real-domain SNI variant).\n"
    "// From backed-up gate: cert->wsnet.thas.cc SAN, URL host->wsnet.thas.cc,\n"
    "// tee dual-stack. NOT the production gate. No assertion/threshold change.\n"
)
src = header + src
OUT.write_text(src, encoding="utf-8", newline="\n")
EVIDENCE.write_text(src, encoding="utf-8", newline="\n")
print("runner_sha256", hashlib.sha256(OUT.read_bytes()).hexdigest())
print("substitutions: cert=1, url=1, listen=1")
