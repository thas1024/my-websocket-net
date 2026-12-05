import json
import pathlib
import shutil
import subprocess
import sys
import time

root = pathlib.Path(__file__).parent
exe = "C:/Users/Administrator/wsnet/wsnet.exe"
flags = subprocess.CREATE_NO_WINDOW
def status():
    task = subprocess.run([exe, "status", "--json"], capture_output=True, text=True, encoding="utf-8", creationflags=flags)
    return json.loads(task.stdout) if task.returncode == 0 else None

for _ in range(40):
    state = status()
    if state and any(h["state"] == "ready" for h in state["hubs"]):
        break
    time.sleep(1)
else:
    raise SystemExit("Client not Ready")
results = []
for attempt in range(1, 4):
    out = root / f"business-{attempt}"
    out.mkdir()
    shutil.copyfile(root.parent / "remote/business-curl.py", out / "business-curl.py")
    (out / "phases.json").write_text("[]")
    triggers = []
    with (out / "business.log").open("w") as output:
        proc = subprocess.Popen([sys.executable, str(out / "business-curl.py")],
                                stdout=output, stderr=subprocess.STDOUT, creationflags=flags)
        while proc.poll() is None:
            state = status()
            if state and any(h["state"] != "ready" for h in state["hubs"]):
                triggers.append(dict(at=time.time(), state=state))
                (out / "degraded-samples.json").write_text(json.dumps(triggers, indent=2))
            time.sleep(0.5)
        code = proc.wait()
    (out / "business.exit").write_text(str(code))
    results.append(dict(attempt=attempt, business_native=code, degraded_samples=len(triggers)))
    (root / "results.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results[-1]), flush=True)
    if code or triggers:
        break
