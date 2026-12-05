import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

scratch = pathlib.Path(sys.argv[1]).resolve()
assert scratch.parent == pathlib.Path("/root")
assert scratch.name.startswith("wsnet-a1-selfcheck-20261108-")
source = scratch / "source"
out = scratch / "diagnostic-admission"
out.mkdir()
overlays = [
    ("crates/wsnet-hub/src/hub.rs", "hub-diag.rs"),
    ("crates/wsnet-node/tests/r08_residency_fairness.rs", "r08-diag.rs"),
]
manifest = json.loads((source / "SELF-CHECK-SNAPSHOT.json").read_text())
expected = {item["path"]: item["sha256"] for item in manifest["files"]}
before = []
for relative, incoming in overlays:
    original = source / relative
    saved = out / (incoming + ".before")
    digest = hashlib.sha256(original.read_bytes()).hexdigest()
    assert digest == expected[relative]
    shutil.copyfile(original, saved)
    before.append({"path": relative, "sha256": digest})
env = os.environ.copy()
env["PATH"] = "/root/.cargo/bin:" + env.get("PATH", "")
env["CARGO_TARGET_DIR"] = str(scratch / "target")
env["CARGO_INCREMENTAL"] = "0"
for name in ("TEMP", "TMP", "TMPDIR"):
    env[name] = str(source / "tmp")
for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
    env.pop(name, None)
env["RUST_LOG"] = "wsnet_node::hub=debug,wsnet_hub::hub=debug"
command = [
    "cargo", "test", "--locked", "--offline", "-j", "2",
    "-p", "wsnet-node", "--test", "r08_residency_fairness",
    "r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline",
    "--", "--exact", "--nocapture", "--test-threads=1",
]
receipt = {"kind": "temporary-read-only-diagnostic", "before": before, "command": command, "runs": []}
try:
    for relative, incoming in overlays:
        shutil.copyfile(scratch / incoming, source / relative)
    receipt["variant"] = [
        {"path": relative, "sha256": hashlib.sha256((source / relative).read_bytes()).hexdigest()}
        for relative, _ in overlays
    ]
    for number in range(1, 11):
        started = time.time()
        with (out / ("run-" + str(number) + ".log")).open("wb") as log:
            result = subprocess.run(command, cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT, check=False)
        row = {"run": number, "native_exit": result.returncode, "elapsed_seconds": time.time() - started}
        receipt["runs"].append(row)
        (out / "result.json").write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps(row), flush=True)
        if result.returncode:
            break
finally:
    for relative, incoming in overlays:
        shutil.copyfile(out / (incoming + ".before"), source / relative)
    receipt["restored"] = [
        {"path": relative, "sha256": hashlib.sha256((source / relative).read_bytes()).hexdigest()}
        for relative, _ in overlays
    ]
    receipt["restored_exactly"] = receipt["restored"] == before
    (out / "result.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"restored_exactly": receipt["restored_exactly"]}), flush=True)
assert receipt["restored_exactly"]
