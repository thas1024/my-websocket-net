#!/usr/bin/env python3
"""V2-9 evidence runner with bulletproof hosts backup/restore.

Runs the final wsnet binary against a local Node http2 front using the
production domain name. The domain is mapped to loopback only inside the
try/finally below; SIGTERM/SIGINT also restore the exact original bytes.
"""
import hashlib
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys

ROOT = pathlib.Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
HOSTS = pathlib.Path("C:/Windows/System32/drivers/etc/hosts")
OUT = ROOT / "tmp/decision-b-20261124/h2-front"
OUT.mkdir(parents=True, exist_ok=True)
BACKUP = ROOT / "tmp/decision-b-20261124/h2-front-hosts.backup.bin"
EXE = ROOT / "target/debug/wsnet.exe"

original = HOSTS.read_bytes()
before_md5 = hashlib.md5(original).hexdigest()
(OUT / "hosts.md5.before").write_text(before_md5 + "\n", encoding="ascii")
shutil.copy2(HOSTS, BACKUP)
exe_sha = hashlib.sha256(EXE.read_bytes()).hexdigest()
(OUT / "exe.sha256").write_text(exe_sha + "\n", encoding="ascii")

entry = b"\r\n127.0.0.1 wsnet.thas.cc\r\n"
restored = {"done": False}


def restore(signum=None, frame=None):
    if restored["done"]:
        return
    restored["done"] = True
    try:
        BACKUP.replace(HOSTS)
        after = hashlib.md5(HOSTS.read_bytes()).hexdigest()
        (OUT / "hosts.md5.after").write_text(after + "\n", encoding="ascii")
        print("HOSTS_RESTORED", "OK" if after == before_md5 else f"MISMATCH {after}", flush=True)
    except Exception as exc:
        print("HOSTS_RESTORE_ERROR", repr(exc), flush=True)


signal.signal(signal.SIGTERM, lambda s, f: (restore(), sys.exit(143)))
signal.signal(signal.SIGINT, lambda s, f: (restore(), sys.exit(130)))

gate_rc = -1
try:
    if b"wsnet.thas.cc" in original:
        print("HOSTS_ENTRY_ALREADY_PRESENT_ABORT", flush=True)
        gate_rc = 98
    else:
        with HOSTS.open("ab") as fh:
            fh.write(entry)
        print("HOSTS_ENTRY_ADDED", flush=True)
        env = dict(os.environ)
        for key in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
                    "all_proxy", "ALL_PROXY"):
            env.pop(key, None)
        env["NO_PROXY"] = "*"
        env["no_proxy"] = "*"
        env["HUB_EXE"] = str(EXE)
        env["H2_EVIDENCE_DIR"] = str(OUT)
        command = ["node", "web/e2e/test-camo-h2-evidence-decisionb.cjs"]
        with (OUT / "gate.log").open("wb") as log:
            process = subprocess.run(command, cwd=str(ROOT), env=env,
                                     stdout=log, stderr=subprocess.STDOUT)
            gate_rc = process.returncode
        (OUT / "gate.exit").write_text(str(gate_rc) + "\n", encoding="ascii")
        print("H2_FRONT_GATE_EXIT", gate_rc, flush=True)
finally:
    restore()

if gate_rc == 0:
    data = json.loads((OUT / "result.json").read_text(encoding="utf-8"))
    print("H2_HEADERS_COUNT", data["count"], flush=True)
    print("PSEUDO_ORDER_OK", data["pseudoOk"], flush=True)
    print("NO_HOST_DOUBLE", data["noDoubleHost"], flush=True)
    print("NO_CONNECTION_HEADER", data["noConn"], flush=True)
print("EXE_SHA256", exe_sha, flush=True)
sys.exit(gate_rc)
