import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tarfile

root = pathlib.Path("/root/wsnet-fix-20261109")
source = root / "source"
archive = root / "source.tar.gz"
assert hashlib.sha256(archive.read_bytes()).hexdigest() == (
    "8b503641fbd8c25b6ef7686a8e5936fb3c8249da1b86c33bda1ddca517282f13")
if sys.argv[1:] == ["prepare"]:
    source.mkdir(exist_ok=False)
    with tarfile.open(archive) as data:
        for member in data.getmembers():
            assert (source / member.name).resolve().is_relative_to(source)
        data.extractall(source)
    (source / "target").symlink_to("/root/wsnet-f9e318a/target", target_is_directory=True)
    print("PREPARED", flush=True)
    raise SystemExit(0)

manifest = json.loads((source / "source-manifest.json").read_text())
def verify():
    assert not [item["path"] for item in manifest["files"] if
                hashlib.sha256((source / item["path"]).read_bytes()).hexdigest() != item["sha256"]]
verify()
scratch = root / "tmp"
scratch.mkdir(exist_ok=True)
env = dict(os.environ)
env.update(PATH="/root/.cargo/bin:" + env["PATH"],
           CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2",
           CARGO_TARGET_DIR="/root/wsnet-f9e318a/target",
           TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch))
results = {}
tasks = [
    ("libraries", ["test", "-p", "wsnet-session", "-p", "wsnet-node", "-p", "wsnet-hub",
                   "--lib", "--", "--test-threads=4"]),
    ("carriers", ["test", "-p", "wsnet-node", "--test", "node", "--test", "carrier_grace",
                  "--test", "recovery", "--test", "post_lanes", "--test", "ws_carrier",
                  "--test", "tls_front", "--test", "supervisor", "--", "--test-threads=2"]),
    ("r08", ["test", "-p", "wsnet-node", "--test", "r08_residency_fairness",
              "r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline",
              "--", "--nocapture"]),
    ("strict-lint", ["clippy", "-p", "wsnet-node", "-p", "wsnet-session",
                     "--all-targets", "--", "-D", "warnings"]),
    ("release", ["build", "--release", "-p", "wsnet"]),
]
for name, args in tasks:
    args = ["cargo", args[0], "--locked", "--offline", *args[1:]]
    with (root / f"{name}.log").open("w") as output:
        task = subprocess.run(args, env=env, cwd=source,
                              stdout=output, stderr=subprocess.STDOUT)
    results[name] = task.returncode
    (root / f"{name}.exit").write_text(str(task.returncode))
    (root / "result.json").write_text(json.dumps(results, indent=2))
    print(f"{name} native exit={task.returncode}", flush=True)
    if task.returncode:
        raise SystemExit(task.returncode)
verify()
results["source_drift"] = 0
results["binary_sha256"] = hashlib.sha256(
    pathlib.Path(env["CARGO_TARGET_DIR"], "release/wsnet").read_bytes()).hexdigest()
results["rustc"] = subprocess.check_output(
    ["/root/.cargo/bin/rustc", "--version"], text=True).strip()
(root / "result.json").write_text(json.dumps(results, indent=2))
print(json.dumps(results), flush=True)
