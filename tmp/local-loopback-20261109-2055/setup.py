import hashlib
import json
import pathlib
import secrets
import shutil
import socket

root = pathlib.Path(__file__).resolve().parent
for port in (28443, 28446, 28081, 21080):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
exe = root / "wsnet.exe"
shutil.copyfile("C:/Users/Administrator/wsnet/wsnet.exe", exe)
(root / "shared.key").write_text(secrets.token_hex(32))
(root / "admin.key").write_text(secrets.token_urlsafe(32))
key = (root / "shared.key").as_posix()
admin = (root / "admin.key").as_posix()
nonce = (root / "auth-nonces.sqlite").as_posix()
(root / "hub.toml").write_text(f'''[server]
hub_id = "loopback-hub"
listen = "127.0.0.1:28443"
auth_nonce_store = "{nonce}"

[server.admin]
listen = "127.0.0.1:28446"
key_file = "{admin}"

[[nodes]]
id = "loopback-client"
key_id = "loopback-1"
secret_file = "{key}"

[[acl]]
caller = "loopback-client"
action = "connect_address"
host_cidr = "127.0.0.1/32"
ports = [28081]
proto = "tcp"
allow = true
''')
(root / "client.toml").write_text(f'''[client]
node_id = "loopback-client"
socks_listen = "127.0.0.1:21080"

[[servers]]
hub_id = "loopback-hub"
url = "http://127.0.0.1:28443"
key_id = "loopback-1"
secret_file = "{key}"
priority = 1

[router]
final = "server"
''')
identity = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (exe, root / "hub.toml", root / "client.toml")}
(root / "deployment-identities.json").write_text(json.dumps(identity, indent=2))
print(json.dumps(identity))
