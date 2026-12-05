"""Final Linux gates for the 2026-11-12 wreq product integration batch.

Run on the prepared Linux host. Fixed source identity, serial Cargo execution,
no threshold/assertion changes, no deployment, no product edits.
"""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import tarfile
import time

root = Path("/root/wsnet-wreq-final-20261117")
archive = root / "final-linux-input.tar.gz"
expected_sha = "2051b43f7b66b33b727202745d62661d3c94378c74a53f62e64d80b04be14b58"
assert hashlib.sha256(archive.read_bytes()).hexdigest() == expected_sha
with tarfile.open(archive) as data:
    for member in data.getmembers():
        assert (root / member.name).resolve().is_relative_to(root)
        assert not member.issym() and not member.islnk()
    data.extractall(root)

source = root / "source"
manifest = json.loads((root / "final-source-manifest.json").read_text())
verify = lambda: all(hashlib.sha256((source / p).read_bytes()).hexdigest() == sha for p, sha in manifest.items())
assert verify()

# Supply registry cache from the already prepared 11-12 host tree.
registry = Path("/root/.cargo/registry")
registry_id = "mirrors.ustc.edu.cn-38d0e5eb5da2abae"
supply_root = Path("/root/wsnet-wreq-integration-20261112")
backups = root / "cache-backups"
backups.mkdir(exist_ok=True)
for package in json.loads((supply_root / "lock-packages.json").read_text()):
    supply = supply_root / "cache-supply/crates" / (package["name"] + "-" + package["version"] + ".crate")
    if supply.exists():
        assert hashlib.sha256(supply.read_bytes()).hexdigest() == package["checksum"]
for kind, target in [
    ("crates", registry / "cache" / registry_id),
    ("index", registry / "index" / registry_id / ".cache"),
]:
    for supply in (supply_root / "cache-supply" / kind).rglob("*"):
        if not supply.is_file():
            continue
        relative = supply.relative_to(supply_root / "cache-supply" / kind)
        dest = target / relative
        if dest.exists() and dest.read_bytes() != supply.read_bytes():
            backup = backups / kind / relative
            backup.parent.mkdir(parents=True, exist_ok=True)
            backup.write_bytes(dest.read_bytes())
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(supply.read_bytes())

old = Path("/root/wsnet-tls-lab-20261109")
scratch = root / "tmp"
scratch.mkdir(exist_ok=True)
env = dict(
    os.environ,
    PATH=str(old / "build-deps/cmake/data/bin") + ":/root/.cargo/bin:" + os.environ["PATH"],
    LIBCLANG_PATH=str(next((old / "build-deps").rglob("libclang.so")).parent),
    TEMP=str(scratch),
    TMP=str(scratch),
    TMPDIR=str(scratch),
    CARGO_TARGET_DIR="/root/wsnet-f9e318a/target",
    CARGO_INCREMENTAL="0",
    CMAKE_GENERATOR="Unix Makefiles",
    CARGO_BUILD_JOBS="2",
)
env["BINDGEN_EXTRA_CLANG_ARGS"] = "-I" + subprocess.check_output(["gcc", "-print-file-name=include"], text=True).strip()

commands = [
    ("node-lib", ["test", "-p", "wsnet-node", "--lib"]),
]
commands += [("serial-" + name, ["test", "-p", "wsnet-node", "--test", name])
             for name in ["tls_front", "ws_carrier", "recovery", "carrier_grace", "post_lanes", "supervisor"]]
commands += [
    ("saturation", ["test", "-p", "wsnet-node", "--test", "r08_residency_fairness",
                    "r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline", "--", "--nocapture"]),
    ("strict-lint", ["clippy", "-p", "wsnet-node", "--all-targets", "--", "-D", "warnings"]),
    ("msrv", ["+1.88.0", "check", "-p", "wsnet-node", "--all-targets"]),
    ("binary", ["build", "-p", "wsnet", "--bin", "wsnet"]),
]

results = []
for name, args in commands:
    # cargo requires the toolchain selector (if any) before the subcommand and
    # generic flags after it. The first attempt put -j2 before `test`, which
    # was a runner CLI error, not a product gate failure; its log is preserved.
    toolchain = [args[0]] if args and args[0].startswith("+") else []
    rest = args[1:] if toolchain else args
    command = ["cargo"] + toolchain + [rest[0], "--locked", "--offline", "-j2"] + rest[1:]
    start = time.time()
    with (root / (name + ".log")).open("w") as log:
        proc = subprocess.run(command, cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT)
    row = {
        "name": name,
        "args": command,
        "native": proc.returncode,
        "seconds": round(time.time() - start, 3),
        "source_unchanged": verify(),
    }
    results.append(row)
    (root / (name + ".exit")).write_text(str(proc.returncode))
    (root / "results.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(row), flush=True)
    if proc.returncode or not row["source_unchanged"]:
        raise SystemExit(proc.returncode or 1)

binary = Path(env["CARGO_TARGET_DIR"]) / "debug/wsnet"
(root / "binary-sha256.txt").write_text(hashlib.sha256(binary.read_bytes()).hexdigest())
print("ALL_LINUX_FINAL_GATES_OK", flush=True)
