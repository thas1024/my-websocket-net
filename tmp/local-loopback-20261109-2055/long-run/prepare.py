import hashlib
import json
import pathlib
import shutil
import socket

root = pathlib.Path(__file__).resolve().parent
prior = root.parent
for port in (28453, 28454, 28456, 21081):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
for name in ("wsnet.exe", "h2-ca.pem", "h2-cert.pem", "h2-key.pem", "shared.key", "admin.key", "h2-front.cjs"):
    shutil.copyfile(prior / name, root / name)
shutil.copyfile(prior.parents[1] / "target/debug/wsnet-loopback-h2-probe.exe",
                root / "wsnet-loopback-h2-probe.exe")
for name in ("h2-hub.toml", "h2-client.toml"):
    config = (prior / name).read_text().replace(prior.as_posix(), root.as_posix())
    (root / name).write_text(config)
identity = {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("wsnet.exe", "wsnet-loopback-h2-probe.exe", "h2-hub.toml",
                         "h2-client.toml", "h2-front.cjs", "h2-ca.pem")}
assert identity["wsnet.exe"] == "e788676b6843316f8b135dae235648b78d6951fe98a905ec60e3372598a1b9d2"
assert identity["wsnet-loopback-h2-probe.exe"] == "cdde40d01e1fae45c1ebc1effad0d30b0c308ec3f00fc0a7fdf26b0abf716304"
(root / "identities.json").write_text(json.dumps(identity, indent=2))
print(json.dumps(identity))
