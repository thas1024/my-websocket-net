#!/usr/bin/env python3
"""Orchestrate an ACTIVE-profile capture on the deployed-same-source binary.

Starts the camo gate (web/e2e/test-camo-regression.cjs) with
`--capture-profile=active` and CAMO_EXPORT_DIR, and concurrently runs
active-driver.py against the gate's own SOCKS5 listener. Nothing in this
ignored tmp/ tree changes product behaviour; the gate's thresholds stay
exactly as they are and its log is preserved verbatim.

Historical note (round4 review §2(c) / §2(f) item 1 / §5.2 N1-N3):
the 2026-11-07 `active-r4` window was captured BEFORE the ruler fix. The gate
had no profile awareness, so idle-only assertions 4 / 4b fired on a saturated
active window (max_gap=1.25s) and the gate ended with **ACTIVE_GATE_EXIT=1**.
`active-r4-gate.log` / `active-r4-orchestrator.log` are kept verbatim and are
NOT rewritten. Also, verdict.py rev1 did **NOT** "downgrade V1-5 / V1-5b to
DEFERRED" — its `apply_profile_gate` kept the computed FAIL as-is. An earlier
version of this docstring claimed the downgrade and was wrong. After the rev2
ruler fix those two items are recorded as PROFILE_N/A (neither PASS nor FAIL,
and they hard-block view ① from being called 正常), and the gate reports 4/4b
as profile-inapplicable. The 10 s / 30 s lines are unchanged on idle.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# 默认不再指向历史证据目录（active-r4 等）：原始证据一律不可覆盖。
# 复用旧 TAG 时必须显式 ACTIVE_ALLOW_OVERWRITE=1，且仍应另取批次目录。
TAG = os.environ.get("ACTIVE_TAG", "active-ruler-check")
OUT = HERE / TAG
EXE = ROOT / "tmp" / "export-7b6f2e9" / "release" / "wsnet-0.2.0-x86_64-pc-windows-gnu.exe"
GATE_LOG = HERE / f"{TAG}-gate.log"
DRIVER_LOG = HERE / f"{TAG}-driver.log"
SECS = int(os.environ.get("ACTIVE_SECS", "150"))
DRIVER_SECS = int(os.environ.get("ACTIVE_DRIVER_SECS", "138"))


def main():
    # 原始证据不可覆盖（循环铁律）：同名目录/日志已存在时直接拒跑。
    existing = ([p for p in (OUT, GATE_LOG, DRIVER_LOG) if p.exists()]
                if os.environ.get("ACTIVE_ALLOW_OVERWRITE") != "1" else [])
    if existing:
        print("refusing to overwrite existing evidence: "
              + ", ".join(str(p) for p in existing), file=sys.stderr)
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    if not EXE.is_file():
        print(f"missing deployed-same-source binary: {EXE}", file=sys.stderr)
        return 2
    env = dict(os.environ)
    for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
              "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
    env["HUB_EXE"] = str(EXE)
    env["CAMO_SECS"] = str(SECS)
    env["CAMO_DUMP"] = "1"
    env["CAMO_EXPORT_DIR"] = str(OUT)

    t0 = time.time()
    with GATE_LOG.open("w", encoding="utf-8", errors="replace") as gl, \
            DRIVER_LOG.open("w", encoding="utf-8", errors="replace") as dl:
        gate = subprocess.Popen(
            ["node", "web/e2e/test-camo-regression.cjs",
             "--capture-profile=active"],
            cwd=str(ROOT), env=env, stdout=gl, stderr=subprocess.STDOUT,
        )
        driver = subprocess.Popen(
            [sys.executable, str(HERE / "active-driver.py"),
             "--secs", str(DRIVER_SECS),
             "--interval", os.environ.get("ACTIVE_INTERVAL", "1.8"),
             "--min-mtime", str(t0), "--out", str(OUT / "active-driver.jsonl")],
            cwd=str(ROOT), stdout=dl, stderr=subprocess.STDOUT,
        )
        driver_rc = driver.wait()
        gate_rc = gate.wait()
    print(f"ACTIVE_GATE_EXIT={gate_rc} ACTIVE_DRIVER_EXIT={driver_rc} "
          f"elapsed={time.time() - t0:.1f}s")
    print(f"gate log:   {GATE_LOG}")
    print(f"driver log: {DRIVER_LOG}")
    print(f"evidence:   {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
