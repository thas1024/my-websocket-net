import base64
import json
import pathlib
import socket
import subprocess
import sys
import threading
import time
import urllib.request

root = pathlib.Path(__file__).resolve().parent / "live"
project = pathlib.Path.cwd()
endpoint = "wsnet-network-resilience-20261110"
stop = threading.Event()
samples = []
summary = {}

def status():
    p = subprocess.run([str(root/"wsnet.exe"), "status", "--json", "--endpoint", endpoint],
                       capture_output=True, text=True, timeout=5)
    return {"at": time.time(), "native": p.returncode,
            "value": json.loads(p.stdout) if p.returncode == 0 else p.stderr}

def sample():
    key = (root/"admin.key").read_text(encoding="utf-8").strip()
    while not stop.is_set():
        try:
            item = status()
            req = urllib.request.Request("http://127.0.0.1:28456/api/state")
            req.add_header("Authorization", "Basic " + base64.b64encode((":"+key).encode()).decode())
            with urllib.request.urlopen(req, timeout=3) as response:
                item["hub"] = json.load(response)
            samples.append(item)
        except Exception as e:
            samples.append({"at": time.time(), "error": repr(e)})
        stop.wait(0.5)

def business(name):
    folder = root/name
    folder.mkdir()
    original = project/"tmp/local-loopback-20261109-2055/business-1/business-curl.py"
    (folder/"business-curl.py").write_text(
        original.read_text(encoding="utf-8").replace("127.0.0.1:21080", "127.0.0.1:21081"),
        encoding="utf-8")
    (folder/"phases.json").write_text("[]", encoding="utf-8")
    p = subprocess.run([sys.executable, str(folder/"business-curl.py")], capture_output=True, text=True)
    (folder/"native.exit").write_text(str(p.returncode))
    (folder/"stdout.log").write_text(p.stdout, encoding="utf-8")
    (folder/"stderr.log").write_text(p.stderr, encoding="utf-8")
    print(name, p.returncode, p.stdout.strip(), flush=True)
    summary[name] = {"native": p.returncode}
    assert p.returncode == 0, name

def receive(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size-len(data))
        if not part:
            raise EOFError(data)
        data += part
    return data

thread = threading.Thread(target=sample)
thread.start()
try:
    assert status()["value"]["hubs"][0]["state"] == "ready"
    business("healthy")
    with socket.create_connection(("127.0.0.1",21081),timeout=18) as sock:
        sock.sendall(b"\x05\x01\x00")
        assert receive(sock,2) == b"\x05\x00"
        sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + (28081).to_bytes(2,"big"))
        reply = receive(sock,10)
        assert reply[:2] == b"\x05\x00", reply
        started = time.time()
        (root/"restriction.json").write_text(json.dumps({"hold_until":started+15}))
        sock.sendall(b"GET /range/262144 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        try:
            received = sock.recv(262144)
            fault = {"started":started,"ended":time.time(),"bytes":len(received),
                     "outcome":"eof" if not received else "data"}
        except ConnectionResetError as e:
            fault = {"started":started,"ended":time.time(),"outcome":"reset","error":repr(e)}
        except socket.timeout as e:
            fault = {"started":started,"ended":time.time(),"outcome":"timeout","error":repr(e)}
        summary["restriction"] = fault
        (root/"restriction-result.json").write_text(json.dumps(fault,indent=2))
        print("restriction",json.dumps(fault),flush=True)
        assert fault["outcome"] in ("eof","reset"), fault
        assert fault["ended"]-started < 18, fault
    remaining = started+15-time.time()
    if remaining > 0:
        stop.wait(remaining)
    (root/"restriction.json").write_text("{}")
    deadline = time.time()+45
    while time.time() < deadline:
        current = status()
        if current["native"] == 0 and current["value"]["hubs"][0]["state"] == "ready":
            summary["ready_after_restriction"] = current
            break
        stop.wait(0.5)
    else:
        raise AssertionError("no Ready within 45s of restriction removal")
    business("after-restriction")
    summary["passed"] = True
except Exception as e:
    summary["passed"] = False
    summary["error"] = repr(e)
finally:
    (root/"restriction.json").write_text("{}")
    stop.set()
    thread.join(10)
    (root/"samples.json").write_text(json.dumps(samples,indent=2),encoding="utf-8")
    (root/"verification.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
    print(json.dumps(summary),flush=True)
raise SystemExit(0 if summary["passed"] else 1)
