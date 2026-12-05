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
prior = root.parent
flags = subprocess.CREATE_NO_WINDOW
auth = base64.b64encode((":" + (root / "admin.key").read_text().strip()).encode()).decode()
result = dict(started=time.time(), passed=False, h1_parallel=[], h2_business=[], bad_samples=[])

def progress(stage, **values):
    row = dict(stage=stage, at=time.time(), **values)
    result["progress"] = row
    (root / "progress.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(row), flush=True)

def helper_state():
    rows = []
    for line in (root / "h2-client.stdout.log").read_text(errors="replace").splitlines():
        if line.startswith("{"):
            try:
                row = json.loads(line)
                if "state" in row:
                    rows.append(row)
            except json.JSONDecodeError:
                pass
    assert rows, "helper emitted no state"
    assert time.time() - rows[-1]["at"] < 3, "helper state stale"
    return rows[-1]

def auth_times():
    text = (root / "h2-client.stdout.log").read_text(errors="replace")
    timestamps = []
    for line in text.splitlines():
        if "wsnet hub session authenticated" in line:
            stamp = re.search(r"\d{4}-\d\d-\d\dT[\d:.]+Z", line)
            assert stamp
            timestamps.append(datetime.datetime.fromisoformat(
                stamp.group().replace("Z", "+00:00")).timestamp())
    return timestamps

def directory(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", "/api/state", headers={"Authorization": "Basic " + auth})
    response = conn.getresponse()
    state = json.loads(response.read())
    conn.close()
    assert response.status == 200
    return [x.get("node_id") if isinstance(x, dict) else x for x in state.get("online", [])]

def snapshot(stage, rollover=False):
    state = helper_state()
    online = directory(28456)
    row = dict(at=time.time(), stage=stage, helper=state, hub_online=online)
    with (root / "h2-samples.jsonl").open("a") as output:
        output.write(json.dumps(row) + "\n")
    if not rollover and (state["state"] != "Ready" or "loopback-client" not in online):
        result["bad_samples"].append(row)
    return row

def monitor(stage, seconds, rollover=False):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        snapshot(stage, rollover)
        time.sleep(0.5)
    if not rollover:
        assert not result["bad_samples"], f"state/directory red in {stage}"

def launch_business(name, port):
    folder = root / name
    folder.mkdir()
    script = (prior / "business-1/business-curl.py").read_text().replace(
        "127.0.0.1:21080", f"127.0.0.1:{port}")
    (folder / "business-curl.py").write_text(script)
    (folder / "phases.json").write_text("[]")
    output = (folder / "business.log").open("w")
    proc = subprocess.Popen([sys.executable, str(folder / "business-curl.py")],
                            stdout=output, stderr=subprocess.STDOUT, creationflags=flags)
    return folder, proc, output

def collect(task):
    folder, proc, output = task
    code = proc.wait()
    output.close()
    (folder / "business.exit").write_text(str(code))
    data = json.loads((folder / "business-curl-v2.json").read_text())
    return dict(name=folder.name, native=code, **data)

def require_business(data):
    assert data["native"] == 0 and data["passed"] and len(data["events"]) == 41, data

def h2_business(name):
    progress(name + "-started")
    task = launch_business(name, 21081)
    while task[1].poll() is None:
        snapshot(name)
        time.sleep(0.5)
    data = collect(task)
    result["h2_business"].append(data)
    progress(name + "-completed", native=data["native"], requests=len(data["events"]),
             seconds=data["ended"]-data["started"], bad_samples=len(result["bad_samples"]))
    require_business(data)
    assert not result["bad_samples"]

try:
    for _ in range(40):
        if helper_state()["state"] == "Ready":
            break
        time.sleep(0.5)
    else:
        raise AssertionError("helper not Ready")
    result["first_auth"] = auth_times()[0]
    assert time.time() - result["first_auth"] < 160, "start too late for fixed helper lifetime"
    # Concurrent original-size real CLI windows are a distinct gate from the h2 helper.
    progress("h1-parallel-and-h2-idle-started")
    pair = [launch_business(f"h1-parallel-{i}", 21080) for i in (1, 2)]
    idle_started = time.monotonic()
    while any(task[1].poll() is None for task in pair):
        monitor("h2-idle-during-h1-parallel", 0.5)
        proc = subprocess.run([str(prior / "wsnet.exe"), "status", "--json",
                               "--endpoint", "wsnet-loopback-20261109"],
                              capture_output=True, text=True, timeout=8, creationflags=flags)
        state = json.loads(proc.stdout) if proc.returncode == 0 else None
        online = directory(28446)
        row = dict(at=time.time(), native=proc.returncode, client=state, hub_online=online)
        with (root / "h1-parallel-samples.jsonl").open("a") as out:
            out.write(json.dumps(row) + "\n")
        if not state or any(h["state"] != "ready" for h in state["hubs"]) or "loopback-client" not in online:
            result["bad_samples"].append(row)
    result["h1_parallel"] = [collect(task) for task in pair]
    for data in result["h1_parallel"]:
        require_business(data)
    assert not result["bad_samples"]
    result["h2_idle_seconds"] = time.monotonic() - idle_started
    if result["h2_idle_seconds"] < 120:
        monitor("h2-idle-tail", 120 - result["h2_idle_seconds"])
    progress("h1-parallel-completed", requests=82)
    for index in range(1, 6):
        h2_business(f"h2-business-{index}")
    progress("waiting-h2-natural-900s-expiry")
    while len(auth_times()) < 2 and time.time() < result["first_auth"] + 930:
        monitor("h2-natural-rollover", 1, rollover=True)
    times = auth_times()
    assert len(times) >= 2, "h2 natural reauthentication not observed"
    result["reauth"] = times[1]
    result["auth_to_reauth_seconds"] = times[1] - times[0]
    assert 895 <= result["auth_to_reauth_seconds"] <= 930
    for _ in range(20):
        row = snapshot("h2-post-rollover-ready", rollover=True)
        if row["helper"]["state"] == "Ready" and "loopback-client" in row["hub_online"]:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("h2 reauth did not align")
    progress("h2-natural-rollover-completed", seconds=result["auth_to_reauth_seconds"])
    h2_business("h2-business-after-rollover")
    monitor("final-drain", 3)
    front = [json.loads(line) for line in (root / "h2-front.stdout.log").read_text().splitlines()
             if line.startswith("{")]
    assert front and all(x["protocol"] == "2.0" for x in front)
    result["front_responses"] = len(front)
    result["front_protocols"] = sorted({x["protocol"] for x in front})
    result["passed"] = True
except Exception as error:
    result["error"] = repr(error)
finally:
    result["ended"] = time.time()
    (root / "verification.json").write_text(json.dumps(result, indent=2))
    progress("finished", passed=result["passed"], error=result.get("error"))
raise SystemExit(0 if result["passed"] else 1)
