"""Package the current controlled source tree for the 2026-11-17 Linux final gates.

Read-only with respect to product source. Writes only tmp/wreq-final-20261117/.
The input set follows tmp/wreq-integration-20261112/package-linux.py exactly:
git-tracked files plus every file under crates/ and bins/, filtered to the
same product paths. Dynamic logs, target/, tmp/ and ~/.tools binaries are not
part of the source identity.
"""
from pathlib import Path
import hashlib
import json
import subprocess
import tarfile
import tomllib

base = Path.cwd()
out = base / "tmp/wreq-final-20261117"
old_batch = base / "tmp/wreq-integration-20261112"
git = (base / "../.tools/git/cmd/git.exe").resolve()

paths = set(subprocess.check_output([str(git), "ls-files", "-z"]).decode().split("\0"))
paths.update(
    str(p.relative_to(base)).replace("\\", "/")
    for folder in ("crates", "bins")
    for p in (base / folder).rglob("*")
    if p.is_file()
)
paths = sorted(
    p
    for p in paths
    if p
    and (p.startswith(("crates/", "bins/", "web/", "scripts/")) or p in ("Cargo.toml", "Cargo.lock", "README.md", "LICENSE-MIT", "LICENSE-APACHE"))
    and (base / p).is_file()
)
manifest = {p: hashlib.sha256((base / p).read_bytes()).hexdigest() for p in paths}
(out / "final-source-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

old = tomllib.loads((old_batch / "before/Cargo.lock").read_text(encoding="utf-8"))["package"]
old = {(p["name"], p["version"]) for p in old}
new = tomllib.loads((base / "Cargo.lock").read_text(encoding="utf-8"))["package"]
registry = base / "../.tools/cargo/registry/src/mirrors.ustc.edu.cn-38d0e5eb5da2abae"
archive_path = out / "final-linux-input.tar.gz"
supplied = []
with tarfile.open(archive_path, "w:gz") as archive:
    for p in paths:
        archive.add(base / p, arcname="source/" + p)
    archive.add(out / "final-source-manifest.json", arcname="final-source-manifest.json")
    for p in new:
        if (p["name"], p["version"]) not in old and p.get("source", "").startswith("registry+"):
            cargo = base / "../.tools/cargo"
            name = p["name"]
            n = len(name)
            index = (
                f"1/{name}" if n == 1 else f"2/{name}" if n == 2 else f"3/{name[0]}/{name}"
                if n == 3 else f"{name[:2]}/{name[2:4]}/{name}"
            )
            cache = cargo / "registry/cache/mirrors.ustc.edu.cn-38d0e5eb5da2abae" / (name + "-" + p["version"] + ".crate")
            metadata = cargo / "registry/index/mirrors.ustc.edu.cn-38d0e5eb5da2abae/.cache" / index
            assert cache.is_file() and metadata.is_file(), name
            archive.add(cache, arcname="cache-supply/crates/" + cache.name)
            archive.add(metadata, arcname="cache-supply/index/" + index)
            supplied.append(name)

receipt = {
    "files": len(manifest),
    "archive_sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
    "bytes": archive_path.stat().st_size,
    "new_registry_packages": supplied,
}
(out / "final-linux-package.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")
print(json.dumps(receipt))
