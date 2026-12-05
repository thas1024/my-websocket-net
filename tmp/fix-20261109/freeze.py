import hashlib
import json
import pathlib
import shutil
import tarfile

root = pathlib.Path.cwd()
out = root / "tmp/fix-20261109"
dest = out / "source"
assert not dest.exists()
previous = json.loads((root / "tmp/deploy-20261108/source-manifest.json").read_text())
files = []
for item in previous["files"]:
    relative = item["path"]
    source = root / relative
    target = dest / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    data = target.read_bytes()
    files.append(dict(path=relative, bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
identity = dict(kind="product-build-input-set-from-prior-export",
                baseHead=previous["baseHead"], files=files)
(out / "source-manifest.json").write_text(json.dumps(identity, indent=2))
with tarfile.open(out / "source.tar.gz", "w:gz") as archive:
    for item in files:
        archive.add(dest / item["path"], arcname=item["path"])
    archive.add(out / "source-manifest.json", arcname="source-manifest.json")
changes = [f["path"] for f, p in zip(files, previous["files"]) if f["sha256"] != p["sha256"]]
receipt = dict(files=len(files), archiveSha256=hashlib.sha256(
    (out / "source.tar.gz").read_bytes()).hexdigest(), changes_from_previous_deployment=changes)
(out / "freeze-result.json").write_text(json.dumps(receipt, indent=2))
print(json.dumps(receipt))
