"""Prepare isolated Linux dependencies and run one Cargo command at a time."""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import zipfile

root = pathlib.Path("/root/wsnet-tls-lab-20261109")
resume = "--resume" in sys.argv
root.mkdir(exist_ok=resume)
archive = pathlib.Path("/root/wsnet-tls-lab-20261109-input.tar.gz")
expected = "4aad5efa0ee8689d5c2e7f56cee712a682d4ea77fb6719c10354e3a1a0bfad05"
assert hashlib.sha256(archive.read_bytes()).hexdigest() == expected
if not resume:
    with tarfile.open(archive) as data:
        for member in data.getmembers():
            assert (root / member.name).resolve().is_relative_to(root)
        data.extractall(root)
deps = root / "build-deps"
for wheel in (root / "wheels").glob("*.whl"):
    with zipfile.ZipFile(wheel) as data:
        for member in data.namelist():
            assert (deps / member).resolve().is_relative_to(deps)
        data.extractall(deps)
for exe in ("cmake", "ctest", "cpack"):
    (deps / "cmake/data/bin" / exe).chmod(0o755)
config = root / "lab/.cargo"
config.mkdir(exist_ok=True)
(config / "config.toml").write_text(
    '[source.crates-io]\nreplace-with = "vendored-sources"\n'
    '[source.vendored-sources]\ndirectory = "' + str(root / "vendor") + '"\n'
)
scratch = root / "tmp"
scratch.mkdir(exist_ok=True)
env = dict(os.environ)
env.update(
    PATH=str(deps / "cmake/data/bin") + ":/root/.cargo/bin:" + env["PATH"],
    LIBCLANG_PATH=str(next(deps.rglob("libclang.so")).parent),
    TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch),
    CARGO_TARGET_DIR=str(root / "target"), CARGO_BUILD_JOBS="2",
    CARGO_INCREMENTAL="0", CMAKE_GENERATOR="Unix Makefiles",
)
gcc_include = subprocess.check_output(["gcc", "-print-file-name=include"], text=True).strip()
env["BINDGEN_EXTRA_CLANG_ARGS"] = "-I" + gcc_include
results = json.loads((root / "result.json").read_text()) if resume else {}

def run(name, args):
    with (root / f"{name}.log").open("w") as output:
        task = subprocess.run(args, cwd=root / "lab", env=env,
                              stdout=output, stderr=subprocess.STDOUT)
    results[name] = task.returncode
    (root / f"{name}.exit").write_text(str(task.returncode))
    (root / "result.json").write_text(json.dumps(results, indent=2))
    print(f"{name} native exit={task.returncode}", flush=True)
    return task.returncode

if not resume and run("install-msrv", ["/root/.cargo/bin/rustup", "toolchain", "install",
                        "1.88.0", "--profile", "minimal", "--component", "clippy"]):
    raise SystemExit(1)
suffix = "-2" if resume else ""
if run("build-msrv" + suffix, ["cargo", "+1.88.0", "build", "--locked", "--offline", "-j", "2"]):
    raise SystemExit(1)
if run("lint-msrv" + suffix, ["cargo", "+1.88.0", "clippy", "--locked", "--offline",
                     "--all-targets", "-j", "2", "--", "-D", "warnings"]):
    raise SystemExit(1)
raise SystemExit(0)
