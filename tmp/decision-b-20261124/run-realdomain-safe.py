#!/usr/bin/env python3
"""Real-domain-SNI camo capture with bulletproof hosts backup/restore.

hosts is modified and restored inside a single try/finally, including on
SIGTERM/SIGINT, so an external kill can never leave a stale entry behind.
"""
import hashlib
import os
import pathlib
import shutil
import signal
import subprocess
import sys

ROOT = pathlib.Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
HOSTS = pathlib.Path("C:/Windows/System32/drivers/etc/hosts")
OUT = ROOT / "tmp/decision-b-20261124/realdomain-final"
EXPORT = OUT / "export"
EXPORT.mkdir(parents=True, exist_ok=True)
BACKUP = ROOT / "tmp/decision-b-20261124/hosts-rd.backup.bin"

original = HOSTS.read_bytes()
before_md5 = hashlib.md5(original).hexdigest()
(OUT / "hosts.md5.before").write_text(before_md5 + "\n", encoding="ascii")
shutil.copy2(HOSTS, BACKUP)

entry = b"\r\n127.0.0.1 wsnet.thas.cc\r\n"
restored = {"done": False}

def restore(signum=None, frame=None):
    if restored["done"]:
        return
    restored["done"] = True
    try:
        BACKUP.replace(HOSTS) if str(HOSTS) != str(BACKUP) else shutil.copy2(BACKUP, HOSTS)
        after = hashlib.md5(HOSTS.read_bytes()).hexdigest()
        (OUT / "hosts.md5.after").write_text(after + "\n", encoding="ascii")
        print("HOSTS_RESTORED", "OK" if after == before_md5 else f"MISMATCH {after}", flush=True)
    except Exception as e:
        print("HOSTS_RESTORE_ERROR", repr(e), flush=True)

signal.signal(signal.SIGTERM, lambda s, f: (restore(), sys.exit(143)))
signal.signal(signal.SIGINT, lambda s, f: (restore(), sys.exit(130)))

gate_rc = -1
try:
    if b"wsnet.thas.cc" not in original:
        with HOSTS.open("ab") as fh:
            fh.write(entry)
        print("HOSTS_ENTRY_ADDED", flush=True)
    else:
        print("HOSTS_ENTRY_ALREADY_PRESENT", flush=True)

    env = dict(os.environ)
    for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
              "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
    env["NO_PROXY"] = "*"
    env["no_proxy"] = "*"
    env["CAMO_SECS"] = "120"
    env["CAMO_DUMP"] = "1"
    env["CAMO_EXPORT_DIR"] = str(EXPORT)
    cmd = ["node", "web/e2e/test-camo-realdomain-evidence.cjs",
           "--capture-profile=idle"]
    with (OUT / "gate.log").open("wb") as log:
        proc = subprocess.run(cmd, cwd=str(ROOT), env=env, stdout=log,
                              stderr=subprocess.STDOUT)
        gate_rc = proc.returncode
    (OUT / "gate.exit").write_text(str(gate_rc) + "\n", encoding="ascii")
    print("CAMO_REALDOMAIN_GATE_EXIT", gate_rc, flush=True)
finally:
    restore()

# Analyse after restore.
import json
from collections import defaultdict
ch = [json.loads(l) for l in (EXPORT / "clienthello.jsonl").open(encoding="utf-8") if l.strip()]
for c in ch:
    print(c["conn"], "sni=", c.get("sni"), "ext=", c["extension_count"], flush=True)
rows = [json.loads(l) for l in (EXPORT / "wire.log").open(encoding="utf-8") if l.strip()]
byc = defaultdict(list)
for r in rows:
    if r.get("dir") == "C>S" and r.get("kind") == "tls_record" and r.get("type") == "handshake":
        byc[r["conn"]].append(r.get("record_bytes"))
sizes = [v[0] for v in byc.values() if v]
print("CH_SIZES", sorted(sizes), flush=True)

# Verdict with original ruler needs no peer note reliance for V1-1 lookup.
subprocess.run([sys.executable, "tmp/mitm/verdict.py", str(EXPORT),
                "--capture-profile", "idle", "--role", "subject",
                "--json", str(OUT / "verdict-orig.json"),
                "--md", str(OUT / "verdict-orig.md")],
               cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    d = json.load((OUT / "verdict-orig.json").open(encoding="utf-8"))
    for x in d["items"]:
        if x["id"] in ("V1-1", "V1-2"):
            print("VERDICT_ORIG", x["id"], x["status"], x["value"], flush=True)
except Exception as e:
    print("VERDICT_ERR", repr(e), flush=True)
