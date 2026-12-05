import base64
import datetime
import hashlib
import http.client
import ipaddress
import json
import pathlib
import re
import subprocess

config = pathlib.Path("/etc/wsnet/server.toml")
text = config.read_text()
match = re.search(r"(?ms)^\[server\.admin\]\s*\n(.*?)(?=^\[|\Z)", text)
assert match, "admin section absent"
section = match.group(1)


def value(name):
    found = re.search(r"(?m)^\s*" + name + r'\s*=\s*("(?:[^"\\]|\\.)*")', section)
    return json.loads(found.group(1)) if found else None


key = value("key")
if not key:
    key = pathlib.Path(value("key_file")).read_text().strip()
listen = value("listen")
host, port = listen.rsplit(":", 1)
host = host.strip("[]")
allowed = re.search(r"(?m)^\s*allow_from\s*=\s*\[([^\]]*)\]", section)
networks = [ipaddress.ip_network(item) for item in re.findall(r'"([^"]+)"', allowed.group(1))] if allowed else []
source = None
if networks:
    addresses = json.loads(subprocess.check_output(["ip", "-j", "addr"], text=True))
    for interface in addresses:
        for address in interface.get("addr_info", []):
            candidate = address["local"]
            if any(ipaddress.ip_address(candidate) in network for network in networks):
                source = candidate
                break
        if source:
            break
    assert source, "no actual local address in admin ACL"
if host in ("0.0.0.0", "::"):
    host = source or "127.0.0.1"
connection = http.client.HTTPConnection(host, int(port), timeout=10, source_address=(source, 0) if source else None)
authorization = base64.b64encode((":" + key).encode()).decode()
connection.request("GET", "/api/state", headers={"Authorization": "Basic " + authorization})
response = connection.getresponse()
status = response.status
body = response.read()
connection.close()
assert status == 200, "admin HTTP " + str(status)
state = json.loads(body)
online = state.get("online", [])
summary = []
for item in online:
    if isinstance(item, dict):
        summary.append({name: item[name] for name in ("node_id", "state", "ready", "platform") if name in item})
    else:
        summary.append(item)
binary = pathlib.Path("/usr/local/bin/wsnet")
print(json.dumps({
    "at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "kind": "read-only-no-config-service-or-identity-change",
    "http_status": status,
    "source_in_existing_admin_acl": bool(source) if networks else "loopback",
    "online_count": len(online),
    "online_nodes": summary,
    "binary_md5": hashlib.md5(binary.read_bytes()).hexdigest(),
}))
