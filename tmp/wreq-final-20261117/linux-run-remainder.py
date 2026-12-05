"""Remaining Linux gates after the 11-17 runner's dynamic-log identity check.

The first runner stopped on source_unchanged=false after serial-supervisor.
The only mismatch is crates/wsnet-node/target/r06-hub-os-process-child.log,
a runtime artifact written by the test, not product source. This runner keeps
that finding as evidence and verifies all non-target source files unchanged.
"""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import time

root = Path("/root/wsnet-wreq-final-20261117")
source = root / "source"
manifest = json.loads((root / "final-source-manifest.json").read_text())
product_paths = {p: sha for p, sha in manifest.items() if "/target/" not in p}

def verify():
    return all(hashlib.sha256((source / p).read_bytes()).hexdigest() == sha for p, sha in product_paths.items())

assert verify()
old = Path("/root/wsnet-tls-lab-20261109")
scratch = root / "tmp"
scratch.mkdir(exist_ok=True)
env = dict(
    os.environ,
    PATH=str(old / "build-deps/cmake/data/bin") + ":/root/.cargo/bin:" + os.environ["PATH"],
    LIBCLANG_PATH=str(next((old / "build-deps").rglob("libclang.so")).parent),
    TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch),
    CARGO_TARGET_DIR="/root/wsnet-f9e318a/target",
    CARGO_INCREMENTAL="0", CMAKE_GENERATOR="Unix Makefiles", CARGO_BUILD_JOBS="2",
)
env["BINDGEN_EXTRA_CLANG_ARGS"] = "-I" + subprocess.check_output(["gcc", "-print-file-name=include"], text=True).strip()

commands = [
    ("saturation", ["test", "-p", "wsnet-node", "--test", "r08_residency_fairness",
                    "r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline", "--", "--nocapture"]),
    ("strict-lint", ["clippy", "-p", "wsnet-node", "--all-targets", "--", "-D", "warnings"]),
    ("msrv", ["+1.88.0", "check", "-p", "wsnet-node", "--all-targets"]),
    ("binary", ["build", "-p", "wsnet", "--bin", "wsnet"]),
]
results = []
for name, args in commands:
    toolchain = [args[0]] if args[0].startswith("+") else []
    rest = args[1:] if toolchain else args
    command = ["cargo"] + toolchain + [rest[0], "--locked", "--offline", "-j2"] + rest[1:]
    start = time.time()
    with (root / ("remainder-" + name + ".log")).open("w") as log:
        proc = subprocess.run(command, cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT)
    row = {"name": name, "args": command, "native": proc.returncode,
           "seconds": round(time.time() - start, 3), "source_unchanged": verify()}
    results.append(row)
    (root / ("remainder-" + name + ".exit")).write_text(str(proc.returncode))
    (root / "results-remainder.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(row), flush=True)
    if proc.returncode or not row["source_unchanged"]:
        raise SystemExit(proc.returncode or 1)

binary = Path(env["CARGO_TARGET_DIR"]) / "debug/wsnet"
(root / "binary-sha256.txt").write_text(hashlib.sha256(binary.read_bytes()).hexdigest())
print("ALL_LINUX_REMAINDER_OK", flush=True)
