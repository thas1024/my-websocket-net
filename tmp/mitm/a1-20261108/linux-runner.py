import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import time


scratch = pathlib.Path(sys.argv[1]).resolve()
assert scratch.parent == pathlib.Path("/root")
assert scratch.name.startswith("wsnet-a1-selfcheck-20261108-")
expected = sys.argv[2].lower()
archive = scratch / "source.tar.gz"
actual = hashlib.sha256(archive.read_bytes()).hexdigest()
assert actual == expected, "uploaded archive identity mismatch"
source = scratch / "source"
source.mkdir()
with tarfile.open(archive, "r:gz") as package:
    for member in package.getmembers():
        target = (source / member.name).resolve()
        assert os.path.commonpath([source, target]) == str(source)
        assert member.isdir() or member.isfile(), "non-regular snapshot member"
    package.extractall(source)
manifest = json.loads((source / "SELF-CHECK-SNAPSHOT.json").read_text())
evidence = scratch / "evidence"
evidence.mkdir()


def source_identity():
    errors = []
    for item in manifest["files"]:
        target = (source / item["path"]).resolve()
        assert os.path.commonpath([source, target]) == str(source)
        data = target.read_bytes()
        if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
            errors.append(item["path"])
    return errors


assert not source_identity(), "source manifest mismatch before execution"
env = os.environ.copy()
env["PATH"] = "/root/.cargo/bin:" + env.get("PATH", "")
env["CARGO_TARGET_DIR"] = str(scratch / "target")
env["CARGO_INCREMENTAL"] = "0"
test_tmp = source / "tmp"
test_tmp.mkdir()
for name in ("TEMP", "TMP", "TMPDIR"):
    env[name] = str(test_tmp)
for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "RUST_LOG"):
    env.pop(name, None)
commands = []
receipt = {
    "kind": "same-executor-linux-self-check-not-independent",
    "archive_sha256": actual,
    "source_files": len(manifest["files"]),
    "source_mismatches_before": [],
    "environment": {name: env.get(name) for name in ("PATH", "CARGO_TARGET_DIR", "CARGO_INCREMENTAL", "TEMP", "TMP", "TMPDIR")},
    "commands": commands,
}
for tool in ("rustc", "cargo", "rustup"):
    args = [tool, "toolchain", "list"] if tool == "rustup" else [tool, "--version"]
    result = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
    receipt[tool] = {"exit": result.returncode, "stdout": result.stdout.strip(), "stderr": result.stderr.strip()}


def persist():
    (evidence / "result.json").write_text(json.dumps(receipt, indent=2) + "\n")


def run(name, arguments):
    started = time.time()
    command = ["cargo"] + arguments
    with (evidence / (name + ".log")).open("wb") as log:
        result = subprocess.run(command, cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT, check=False)
    row = {"name": name, "command": command, "native_exit": result.returncode, "elapsed_seconds": time.time() - started}
    commands.append(row)
    persist()
    print(json.dumps(row), flush=True)
    return result.returncode


print(json.dumps({"phase": "identity_verified", "source_files": len(manifest["files"]), "archive_sha256": actual}), flush=True)
persist()
base = ["test", "--locked", "--offline", "-j", "2"]
failed = False
for number in range(1, 11):
    code = run("r08-original-" + str(number), base + [
        "-p", "wsnet-node", "--test", "r08_residency_fairness",
        "r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline",
        "--", "--exact", "--nocapture", "--test-threads=1",
    ])
    failed |= code != 0
if not failed:
    gates = [
        ("r08-full", base + ["-p", "wsnet-node", "--test", "r08_residency_fairness", "--", "--nocapture", "--test-threads=1"]),
        ("hub-integration", base + ["-p", "wsnet-hub", "--test", "hub", "--", "--test-threads=1"]),
        ("affected-libs", base + ["-p", "wsnet-session", "-p", "wsnet-hub", "-p", "wsnet-node", "--lib", "--", "--test-threads=1"]),
        ("clippy", ["clippy", "--locked", "--offline", "-j", "2", "-p", "wsnet-session", "-p", "wsnet-hub", "-p", "wsnet-node", "--all-targets", "--", "-D", "warnings"]),
        ("binary-build", ["build", "--locked", "--offline", "-j", "2", "-p", "wsnet"]),
    ]
    for name, arguments in gates:
        if run(name, arguments) != 0:
            failed = True
            break
receipt["source_mismatches_after"] = source_identity()
receipt["passed"] = not failed and not receipt["source_mismatches_after"]
binary = scratch / "target/debug/wsnet"
if binary.exists():
    receipt["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
persist()
print(json.dumps({"phase": "completed", "passed": receipt["passed"], "source_mismatches_after": receipt["source_mismatches_after"]}), flush=True)
raise SystemExit(0 if receipt["passed"] else 1)
