import hashlib
import json
import pathlib
import shutil
import tarfile

root = pathlib.Path.cwd()
out = root/"tmp/deploy-20261108"
dest = out/"source"
assert not dest.exists()
previous = json.loads((root/"tmp/mitm/a1-20261108/final-working-tree-inputs.json").read_text())
files = []
for item in previous["files"]:
    relative = item["path"]
    src = root/relative
    target = dest/relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, target)
    data = target.read_bytes()
    files.append(dict(path=relative, bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
assert len(files) == len(previous["files"])
identity = dict(kind="dirty-working-tree-byte-exact-deployment-export",
                baseHead=previous["baseHead"], files=files)
(out/"source-manifest.json").write_text(json.dumps(identity, indent=2))
with tarfile.open(out/"source.tar.gz", "w:gz") as tf:
    for item in files:
        tf.add(dest/item["path"], arcname=item["path"])
    tf.add(out/"source-manifest.json", arcname="source-manifest.json")
print(json.dumps(dict(files=len(files), archiveSha256=hashlib.sha256((out/"source.tar.gz").read_bytes()).hexdigest(),
                      changes_from_prior_manifest=[f["path"] for f,p in zip(files, previous["files"]) if f["sha256"] != p["sha256"]])))
