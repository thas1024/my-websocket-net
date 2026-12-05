import collections
import hashlib
import json
import pathlib

project = pathlib.Path.cwd()
root = pathlib.Path(__file__).resolve().parent
live = root/"live"
def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

prior = read(project/"tmp/fix-20261109/v2/source-manifest.json")
files = []
drift = []
for old in prior["files"]:
    path = project/old["path"]
    now = digest(path) if path.is_file() else None
    files.append({"path":old["path"],"sha256":now})
    if now != old["sha256"]:
        drift.append({"path":old["path"],"previous":old["sha256"],"current":now})
(root/"source-manifest.json").write_text(json.dumps({
    "baseHead":prior["baseHead"],"files":files,"drift_from_v2":drift},indent=2),encoding="utf-8")
allowed = {"crates/wsnet-node/src/http.rs", "crates/wsnet-node/src/hub.rs",
           "crates/wsnet-node/src/endpoint.rs"}
assert {item["path"] for item in drift if not item["path"].startswith("docs/")} == allowed, drift
verification = read(live/"verification.json")
samples = read(live/"samples.json")
windows = {}
for name in ("healthy","after-restriction"):
    business = read(live/name/"business-curl-v2.json")
    selected = [s for s in samples if business["started"] <= s["at"] <= business["ended"]]
    bad = [s for s in selected if
           s.get("native") != 0 or s.get("value",{}).get("hubs",[]) !=
           [{"hub_id":"loopback-hub","state":"ready"}] or
           [n["node_id"] for n in s.get("hub",{}).get("online",[])] != ["loopback-client"]]
    windows[name] = {"passed":business["passed"],"requests":len(business["events"]),
                     "seconds":business["ended"]-business["started"],
                     "samples":len(selected),"bad_samples":len(bad)}
    assert not bad, bad[:3]
front = []
for line in (live/"front.stdout.log").read_text(encoding="utf-8").splitlines():
    if line.startswith("{"):
        front.append(json.loads(line))
responses = [e for e in front if "protocol" in e]
protocols = collections.Counter((e["protocol"],e["status"]) for e in responses)
assert all(key[0] == "2.0" for key in protocols), protocols
assert verification["passed"] and read(live/"short-verification.json")["passed"]
summary = {
    "kind":"same-agent-local-self-check",
    "binary_kind":"debug actual wsnet CLI",
    "binary_sha256":digest(live/"wsnet.exe"),
    "lock_sha256":digest(project/"Cargo.lock"),
    "build_input_drift_from_v2":drift,
    "windows":windows,
    "restriction":verification["restriction"],
    "ready_after_hold_start_seconds":verification["ready_after_restriction"]["at"]-
                                    verification["restriction"]["started"],
    "short_profiles":read(live/"short-verification.json"),
    "h2_responses":{f"{key[0]}/{key[1]}":count for key,count in protocols.items()},
    "fixture_holds":sum(e.get("event")=="fixture-hold" for e in front),
    "gates":read(root/"gates.json"),
    "native_exits":{p.name:int(p.read_text(encoding="utf-8-sig").strip())
                    for p in root.glob("*.exit")},
    "final_status":read(live/"final-status.json"),
    "limitations":[
        "POST delay fixture can ACK TCP locally; not raw packet-loss reproduction",
        "new pool helps only existing recovery trigger; proof-only due does not rotate",
        "idle camo gate does not certify recovery spacing/entropy/browser TLS shape",
        "Windows self-check only; no new Linux build, independent TEST/REVIEW or release",
        "remote deployment and NO-GO unchanged; wreq-util paused"
    ],
}
summary["states"] = dict(collections.Counter(
    ",".join(h["state"] for h in s.get("value",{}).get("hubs",[])) or "missing"
    for s in samples))
(root/"acceptance-summary.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
print(json.dumps({key:summary[key] for key in ("binary_sha256","windows","h2_responses","states")}))
