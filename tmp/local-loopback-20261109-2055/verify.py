import base64
import datetime
import http.client
import json
import pathlib
import re
import subprocess
import sys
import time

root = pathlib.Path(__file__).resolve().parent
exe = str(root / "wsnet.exe")
endpoint = "wsnet-loopback-20261109"
flags = subprocess.CREATE_NO_WINDOW
auth = base64.b64encode((":" + (root / "admin.key").read_text().strip()).encode()).decode()
summary = dict(started=time.time(), passed=False, stages=[], business=[])
bad = []

def log(stage, **values):
    item = dict(stage=stage, at=time.time(), **values)
    summary["stages"].append(item)
    (root / "progress.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(item), flush=True)

def authentication_times():
    text = (root / "client.stderr.log").read_text(errors="replace")
    return [datetime.datetime.fromisoformat(line.split()[0].replace("Z", "+00:00")).timestamp()
            for line in text.splitlines() if "wsnet hub session authenticated" in line]

def snapshot(stage):
    proc = subprocess.run([exe, "status", "--json", "--endpoint", endpoint],
                          capture_output=True, text=True, creationflags=flags, timeout=8)
    state = json.loads(proc.stdout) if proc.returncode == 0 else None
    connection = http.client.HTTPConnection("127.0.0.1", 28446, timeout=5)
    connection.request("GET", "/api/state", headers={"Authorization": "Basic " + auth})
    response = connection.getresponse()
    body = json.loads(response.read())
    connection.close()
    assert response.status == 200
    online = [item.get("node_id") if isinstance(item, dict) else item for item in body.get("online", [])]
    sample = dict(at=time.time(), stage=stage, status_native=proc.returncode,
                  client=state, hub_online=online)
    with (root / "status-samples.jsonl").open("a") as out:
        out.write(json.dumps(sample) + "\n")
    ready = bool(state and state["hubs"] and all(h["state"] == "ready" for h in state["hubs"]))
    return sample, ready

def monitor(stage, seconds, rollover=False):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        sample, ready = snapshot(stage)
        if not rollover and (not ready or "loopback-client" not in sample["hub_online"]):
            bad.append(sample)
            raise AssertionError(f"non-Ready or directory mismatch in {stage}")
        time.sleep(0.5)

def business(name):
    folder = root / name
    folder.mkdir()
    # Only addresses/port and descriptive metadata change; preserve the original
    # byte fixture, 20 rounds/120s pacing, 18s timeout and exact assertions.
    original = root.parent / "fix-20261109/v2/business-curl.py"
    script = original.read_text()
    replacements = {
        "127.0.0.1:11080": "127.0.0.1:21080",
        "https://httpbingo.org/range/262144": "http://127.0.0.1:28081/range/262144",
        "https://httpbingo.org/post": "http://127.0.0.1:28081/post",
        "http://example.com/": "http://127.0.0.1:28081/",
        "curl SOCKS5 hostname, system TLS verification": "curl SOCKS5 hostname, isolated loopback HTTP target",
    }
    for before, after in replacements.items():
        assert before in script
        script = script.replace(before, after)
    (folder / "business-curl.py").write_text(script)
    (folder / "driver-adaptations.json").write_text(json.dumps(replacements, indent=2))
    (folder / "phases.json").write_text("[]")
    log(name + "-started")
    with (folder / "business.log").open("w") as output:
        proc = subprocess.Popen([sys.executable, str(folder / "business-curl.py")],
                                stdout=output, stderr=subprocess.STDOUT, creationflags=flags)
        while proc.poll() is None:
            sample, ready = snapshot(name)
            if not ready or "loopback-client" not in sample["hub_online"]:
                bad.append(sample)
            time.sleep(0.5)
        code = proc.wait()
    (folder / "business.exit").write_text(str(code))
    result = json.loads((folder / "business-curl-v2.json").read_text())
    summary["business"].append(dict(name=name, native=code, **result))
    log(name + "-completed", native=code, requests=len(result["events"]),
        bad_samples=len(bad), seconds=result["ended"] - result["started"])
    assert code == 0 and result["passed"] and len(result["events"]) == 41
    assert not bad, "non-Ready or directory mismatch during business"

try:
    sample, ready = snapshot("initial")
    assert ready and "loopback-client" in sample["hub_online"], sample
    first_auth = authentication_times()[0]
    summary["first_auth"] = first_auth
    log("idle-120-started")
    monitor("idle-120", 120)
    log("idle-120-completed")
    for index in range(1, 4):
        business(f"business-{index}")
    log("waiting-natural-900s-expiry")
    deadline = first_auth + 930
    while len(authentication_times()) < 2 and time.time() < deadline:
        # Expected withdrawal during the natural auth lifetime boundary is
        # recorded separately; no data request is retried or weakened.
        monitor("natural-rollover", 1, rollover=True)
    times = authentication_times()
    assert len(times) >= 2, "no natural reauthentication by original TTL + 30 seconds"
    summary["reauth"] = times[1]
    summary["auth_to_reauth_seconds"] = times[1] - first_auth
    assert 895 <= summary["auth_to_reauth_seconds"] <= 930
    for _ in range(20):
        sample, ready = snapshot("post-rollover-ready")
        if ready and "loopback-client" in sample["hub_online"]:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("post-rollover Client/Hub not aligned")
    log("natural-rollover-completed", seconds=summary["auth_to_reauth_seconds"])
    business("business-after-rollover")
    monitor("final-drain", 3)
    sample, ready = snapshot("final")
    assert ready and sample["client"]["counters"]["streams_open"] == 0
    summary["passed"] = True
except Exception as error:
    summary["error"] = repr(error)
finally:
    summary["bad_samples"] = bad
    summary["ended"] = time.time()
    (root / "verification.json").write_text(json.dumps(summary, indent=2))
    log("finished", passed=summary["passed"], error=summary.get("error"))
raise SystemExit(0 if summary["passed"] else 1)
