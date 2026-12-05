import hashlib
import json
import pathlib
import socket
import subprocess
import time

root = pathlib.Path(__file__).resolve().parent/"live"
expected = bytes(97+i%26 for i in range(262144))
results = []

def exact(sock, count):
    data = b""
    while len(data) < count:
        more = sock.recv(count-len(data))
        if not more:
            raise EOFError(len(data))
        data += more
    return data

def state():
    p = subprocess.run([str(root/"wsnet.exe"), "status", "--json", "--endpoint",
                        "wsnet-network-resilience-20261110"],capture_output=True,text=True,timeout=5)
    assert p.returncode == 0
    return json.loads(p.stdout)

try:
    for duration in (5.25, 8):
        assert state()["hubs"][0]["state"] == "ready"
        with socket.create_connection(("127.0.0.1",21081),timeout=18) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert exact(sock,2) == b"\x05\x00"
            sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + (28081).to_bytes(2,"big"))
            assert exact(sock,10)[:2] == b"\x05\x00"
            started = time.time()
            item = {"duration":duration,"started":started,"samples":[]}
            results.append(item)
            (root/"restriction.json").write_text(json.dumps({"hold_until":started+duration}))
            sock.sendall(b"GET /range/262144 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            # Sample proof-due state while the existing flow waits.
            time.sleep(3)
            item["samples"].append({"at":time.time(),"value":state()})
            data = b""
            while True:
                more = sock.recv(65536)
                if not more:
                    break
                data += more
            item["ended"] = time.time()
            head,body = data.split(b"\r\n\r\n",1)
            item.update(bytes=len(body),sha256=hashlib.sha256(body).hexdigest())
            assert head.startswith(b"HTTP/1.1 200") and body == expected
            item["passed"] = True
        (root/"restriction.json").write_text("{}")
        deadline=time.time()+10
        while time.time() < deadline:
            if state()["hubs"][0]["state"] == "ready":
                break
            time.sleep(0.25)
        else:
            raise AssertionError("no Ready after short hold")
        print(json.dumps(item),flush=True)
    passed = True
except Exception as e:
    passed = False
    if results:
        results[-1]["error"] = repr(e)
finally:
    (root/"restriction.json").write_text("{}")
    (root/"short-verification.json").write_text(json.dumps({"passed":passed,"results":results},indent=2))
raise SystemExit(0 if passed else 1)
