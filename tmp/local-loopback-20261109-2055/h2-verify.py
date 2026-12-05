import json
import pathlib
import subprocess
import sys
import time

root = pathlib.Path(__file__).resolve().parent
result = dict(started=time.time(), passed=False, bad_samples=[])
folder = root / "h2-business"
folder.mkdir()

def sample():
    lines = (root / "h2-client.stdout.log").read_text(errors="replace").splitlines()
    rows = []
    for line in lines:
        if line.startswith("{"):
            try:
                item = json.loads(line)
                if "state" in item:
                    rows.append(item)
            except json.JSONDecodeError:
                pass
    assert rows, "h2 helper emitted no state"
    latest = rows[-1]
    assert time.time() - latest["at"] < 3, "h2 helper state became stale"
    with (root / "h2-status-samples.jsonl").open("a") as output:
        output.write(json.dumps(latest) + "\n")
    if latest["state"] != "Ready":
        result["bad_samples"].append(latest)

try:
    sample()
    assert not result["bad_samples"]
    print("h2 idle 120 seconds started", flush=True)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        sample()
        time.sleep(0.5)
    assert not result["bad_samples"], "h2 idle lost Ready"
    result["idle_seconds"] = time.time() - result["started"]
    print("h2 idle passed; original-size business started", flush=True)
    script = (root / "business-1/business-curl.py").read_text().replace(
        "127.0.0.1:21080", "127.0.0.1:21081")
    (folder / "business-curl.py").write_text(script)
    (folder / "phases.json").write_text("[]")
    with (folder / "business.log").open("w") as output:
        proc = subprocess.Popen([sys.executable, str(folder / "business-curl.py")],
                                stdout=output, stderr=subprocess.STDOUT,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        while proc.poll() is None:
            sample()
            time.sleep(0.5)
        code = proc.wait()
    (folder / "business.exit").write_text(str(code))
    result["business_native"] = code
    result["business"] = json.loads((folder / "business-curl-v2.json").read_text())
    assert code == 0 and result["business"]["passed"] and len(result["business"]["events"]) == 41
    assert not result["bad_samples"], "h2 business lost Ready"
    requests = [json.loads(line) for line in (root / "h2-front.stdout.log").read_text().splitlines()
                if line.startswith("{")]
    assert requests and all(row["protocol"] == "2.0" for row in requests)
    result["front_response_count"] = len(requests)
    result["front_protocols"] = sorted({row["protocol"] for row in requests})
    result["passed"] = True
except Exception as error:
    result["error"] = repr(error)
finally:
    result["ended"] = time.time()
    (root / "h2-verification.json").write_text(json.dumps(result, indent=2))
    print(json.dumps({k: result[k] for k in ("passed", "error") if k in result}), flush=True)
raise SystemExit(0 if result["passed"] else 1)
