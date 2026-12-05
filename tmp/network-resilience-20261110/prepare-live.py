import hashlib
import json
import pathlib
import shutil
import socket

project = pathlib.Path.cwd()
root = pathlib.Path(__file__).resolve().parent / "live"
root.mkdir()
prior = project / "tmp/local-loopback-20261109-2055"
for port in (28453, 28454, 28456, 21081):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
shutil.copyfile(project / "target/debug/wsnet.exe", root / "wsnet.exe")
for name in ("shared.key", "admin.key", "h2-ca.pem", "h2-cert.pem", "h2-key.pem"):
    shutil.copyfile(prior / name, root / name)
for name in ("h2-hub.toml", "h2-client.toml"):
    text = (prior / name).read_text(encoding="utf-8").replace(prior.as_posix(), root.as_posix())
    if name == "h2-client.toml":
        text += f'\n[transport]\nextra_ca_files = ["{(root / "h2-ca.pem").as_posix()}"]\n'
    (root / name).write_text(text, encoding="utf-8")
front = (prior / "h2-front.cjs").read_text(encoding="utf-8")
front = front.replace("server.on('request', (req, res) => {", """server.on('request', async (req, res) => {
  let control = {};
  try { control = JSON.parse(fs.readFileSync(path.join(root, 'restriction.json'), 'utf8')); } catch {}
  if (req.method === 'POST' && control.hold_until > Date.now()/1000) {
    console.log(JSON.stringify({event:'fixture-hold',at:Date.now()/1000}));
    await new Promise(resolve => setTimeout(resolve, (control.hold_until-Date.now()/1000)*1000));
    if (req.destroyed || res.destroyed) return;
  }""")
(root / "h2-front.cjs").write_text(front, encoding="utf-8")
identity = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (root / "wsnet.exe", root / "h2-client.toml", root / "h2-hub.toml", root / "h2-front.cjs")}
(root / "identities.json").write_text(json.dumps(identity, indent=2))
print(json.dumps(identity))
