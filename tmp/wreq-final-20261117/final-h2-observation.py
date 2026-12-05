"""Final local binary TLS/H2 observation for the 11-12 wreq batch.

Copies the already reviewed 11-12 observer into this batch's evidence dir with
only path/date identifiers changed, then runs preparation, live HTTP/WSS
capture and independent HPACK/ClientHello analysis. No product/assertion/threshold edits.
"""
from pathlib import Path
import json
import subprocess
import sys

root = Path.cwd()
out = root / "tmp/wreq-final-20261117"
old = root / "tmp/wreq-integration-20261112"
for name in ("run-live-final.py", "analyze-product.py"):
    text = (old / name).read_text(encoding="utf-8")
    text = text.replace("tmp/wreq-integration-20261112/live-final", "tmp/wreq-final-20261117/live-final")
    text = text.replace("-20261112", "-20261117")
    (out / name).write_text(text, encoding="utf-8")

steps = [
    ("prepare", [sys.executable, str(out / "prepare-live-capture-openssl.py")]),
    ("run", [sys.executable, str(out / "run-live-final.py")]),
]
results = {}
for name, command in steps:
    with (out / ("h2-" + name + ".log")).open("w", encoding="utf-8") as log:
        proc = subprocess.run(command, cwd=root, stdout=log, stderr=subprocess.STDOUT)
    results[name] = proc.returncode
    (out / ("h2-" + name + ".exit")).write_text(str(proc.returncode))
    print(name, proc.returncode, flush=True)
    if proc.returncode:
        raise SystemExit(proc.returncode)

live = out / "live-final"
with (out / "h2-analyze.log").open("w", encoding="utf-8") as log:
    proc = subprocess.run([sys.executable, str(out / "analyze-product.py"), str(live)], cwd=root, stdout=log, stderr=subprocess.STDOUT)
results["analyze"] = proc.returncode
(out / "h2-analyze.exit").write_text(str(proc.returncode))
print("analyze", proc.returncode, flush=True)

summary = {
    "gates": results,
    "live_result": json.loads((live / "result.json").read_text(encoding="utf-8")),
    "comparison": json.loads((live / "comparison.json").read_text(encoding="utf-8")),
}
(out / "h2-observation-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
raise SystemExit(proc.returncode)
