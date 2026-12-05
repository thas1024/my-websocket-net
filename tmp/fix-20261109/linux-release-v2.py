import hashlib
import json
import os
import pathlib
import subprocess
import tarfile

root = pathlib.Path("/root/wsnet-fix-20261109")
source = root / "source-v2"
archive = root / "source-v2.tar.gz"
assert hashlib.sha256(archive.read_bytes()).hexdigest() == (
    "a2cac3af1669a7a54d131cd6f12173201dc9a98a6b9a00f5d72dbdb316e8e140")
source.mkdir(exist_ok=False)
with tarfile.open(archive) as bundle:
    for member in bundle.getmembers():
        assert (source / member.name).resolve().is_relative_to(source)
    bundle.extractall(source)
(source / "target").symlink_to("/root/wsnet-f9e318a/target", target_is_directory=True)
manifest = json.loads((source / "source-manifest.json").read_text())
def verify():
    assert not [item["path"] for item in manifest["files"] if
                hashlib.sha256((source / item["path"]).read_bytes()).hexdigest() != item["sha256"]]
verify()
# Gates ran at source/, before rebuilding WASM. Bind their exact Rust inputs.
tested = root / "source"
rust_inputs = [item for item in manifest["files"] if item["path"].endswith((".rs", ".toml", ".lock"))]
assert not [item["path"] for item in rust_inputs if
            hashlib.sha256((tested / item["path"]).read_bytes()).hexdigest() != item["sha256"]]
env = dict(os.environ)
env.update(PATH="/root/.cargo/bin:" + env["PATH"], CARGO_BUILD_JOBS="2",
           CARGO_INCREMENTAL="0", CARGO_TARGET_DIR="/root/wsnet-f9e318a/target",
           TEMP=str(root / "tmp"), TMP=str(root / "tmp"), TMPDIR=str(root / "tmp"))
with (root / "release-v2.log").open("w") as output:
    task = subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "-p", "wsnet"],
                          cwd=source, env=env, stdout=output, stderr=subprocess.STDOUT)
(root / "release-v2.exit").write_text(str(task.returncode))
result = dict(native_exit=task.returncode, tested_rust_input_drift=0)
if task.returncode == 0:
    verify()
    result.update(source_drift=0, source_files=len(manifest["files"]),
                  hub_sha256=hashlib.sha256((source / "target/release/wsnet").read_bytes()).hexdigest())
(root / "release-v2-result.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result), flush=True)
raise SystemExit(task.returncode)
