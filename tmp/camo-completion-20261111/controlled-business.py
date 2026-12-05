import base64
import hashlib
import json
import pathlib
import subprocess
import time

out=pathlib.Path(__file__).parent
info=json.loads((out/"target-info.json").read_text())
targetbase="http://["+info["address"]+"]:"+str(info["port"])
expected=bytes(97+i%26 for i in range(262144))
upload=bytes((i*37+11)%256 for i in range(65536))
(out/"upload-fixture.bin").write_bytes(upload)
def request(url,body=False):
    target=out/("upload-response.json" if body else "download-response.bin")
    cmd=["curl.exe","--noproxy","","--socks5-hostname","127.0.0.1:11080","--max-time","18",
         "--silent","--show-error","--output",str(target),"--write-out","%{http_code}",url]
    if body: cmd+=["--header","Content-Type: application/octet-stream","--data-binary","@"+str(out/"upload-fixture.bin")]
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=22)
    assert p.returncode==0,dict(exit=p.returncode,stderr=p.stderr)
    return int(p.stdout),target.read_bytes()

phases=json.loads((out/"phases.json").read_text())
for p in phases:
    if p["name"]=="client-active":p["name"]="client-active-first-failed"
    if p["name"]=="client-active-success":p["name"]="client-active-upload-fixture-failed"
phase=dict(name="client-active-success-v2",start=time.time(),end=0)
phases.append(phase)
events=[]
result=dict(started=phase["start"],driver="curl SOCKS5 to Hub-local source-restricted IPv6 HTTP fixture; outer production TLS/H2",events=events)
try:
    for i in range(20):
        t=time.time()
        status,data=request(targetbase+"/range/262144")
        event=dict(index=i,kind="download",start=t,end=time.time(),http=status,bytes=len(data),
                   sha256=hashlib.sha256(data).hexdigest(),expectedSha256=hashlib.sha256(expected).hexdigest())
        events.append(event)
        assert status==200 and data==expected,event
        t=time.time()
        status,data=request(targetbase+"/post",True)
        echoed=json.loads(data)["data"]
        prefix="data:application/octet-stream;base64,"
        recovered=base64.urlsafe_b64decode(echoed[len(prefix):]) if echoed.startswith(prefix) else echoed.encode()
        event=dict(index=i,kind="upload-echo",start=t,end=time.time(),http=status,bytes=len(recovered),
                   sha256=hashlib.sha256(recovered).hexdigest(),expectedSha256=hashlib.sha256(upload).hexdigest())
        events.append(event)
        assert status==200 and recovered==upload,event
        time.sleep(max(0,phase["start"]+(i+1)*6-time.time()))
    status,data=request(targetbase+"/")
    events.append(dict(kind="plain-http",http=status,bytes=len(data),end=time.time()))
    assert status==200 and b"Example Domain" in data
    result["passed"]=True
except Exception as e:
    result["passed"]=False
    result["error"]=repr(e)
finally:
    phase["end"]=time.time()
    result["ended"]=phase["end"]
    (out/"phases.json").write_text(json.dumps(phases,indent=2))
    (out/"business-curl-v2.json").write_text(json.dumps(result,indent=2))
    print(json.dumps(dict(passed=result["passed"],events=len(events),seconds=phase["end"]-phase["start"],error=result.get("error"))),flush=True)
raise SystemExit(0 if result["passed"] else 1)
