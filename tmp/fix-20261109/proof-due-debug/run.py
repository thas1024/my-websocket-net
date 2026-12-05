import json
import pathlib
import shutil
import subprocess
import sys
import time

root = pathlib.Path(__file__).parent
exe = "C:/Users/Administrator/wsnet/wsnet.exe"
for _ in range(40):
    state = subprocess.run([exe, "status", "--json"], capture_output=True, text=True)
    if state.returncode == 0 and any(h["state"] == "ready" for h in json.loads(state.stdout)["hubs"]):
        (root / "initial-status.json").write_text(state.stdout)
        break
    time.sleep(1)
else:
    raise SystemExit("debug Client not Ready")

results = {}
for attempt in range(1, 6):
    out = root / f"business-{attempt}"
    out.mkdir()
    shutil.copyfile(root.parent / "v2/business-curl.py", out / "business-curl.py")
    (out / "phases.json").write_text("[]")
    with (out / "business.log").open("w") as output:
        proc = subprocess.run([sys.executable, str(out / "business-curl.py")],
                              stdout=output, stderr=subprocess.STDOUT)
    (out / "business.exit").write_text(str(proc.returncode))
    results[str(attempt)] = proc.returncode
    (root / "results.json").write_text(json.dumps(results, indent=2))
    print(f"attempt={attempt} native={proc.returncode}", flush=True)
    if proc.returncode:
        raise SystemExit(proc.returncode)
