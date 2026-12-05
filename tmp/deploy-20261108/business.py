"""Real SOCKS5 remote-DNS -> Client -> deployed Hub -> public HTTPS, byte checked."""
import base64
import hashlib
import http.client
import json
import pathlib
import socket
import ssl
import time

out=pathlib.Path(__file__).parent
def exact(s,n):
    b=b""
    while len(b)<n:
        x=s.recv(n-len(b))
        if not x: raise EOFError("SOCKS handshake EOF")
        b+=x
    return b
def request(host,path,body=None,secure=True):
    s=socket.create_connection(("127.0.0.1",11080),timeout=18)
    s.settimeout(18)
    try:
        s.sendall(b"\x05\x01\x00")
        assert exact(s,2)==b"\x05\x00"
        h=host.encode("idna")
        s.sendall(b"\x05\x01\x00\x03"+bytes([len(h)])+h+(443 if secure else 80).to_bytes(2,"big"))
        ver,rep,res,typ=exact(s,4)
        assert ver==5 and rep==0,("SOCKS reply",rep)
        exact(s,4 if typ==1 else 16 if typ==4 else exact(s,1)[0])
        exact(s,2)
        if secure: s=ssl.create_default_context().wrap_socket(s,server_hostname=host)
        method="POST" if body is not None else "GET"
        headers=f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
        if body is not None:
            headers+=f"Content-Type: application/octet-stream\r\nContent-Length: {len(body)}\r\n"
        s.sendall((headers+"\r\n").encode()+(body or b""))
        response=http.client.HTTPResponse(s)
        response.begin()
        data=response.read()
        return response.status,data
    finally: s.close()

events=[]
start=time.time()
result=dict(started=start, route="SOCKS5 remote DNS / Hub TCP exit; no Mac browser exit", events=events)
try:
    expected=bytes(97+i%26 for i in range(262144))
    upload=bytes((i*37+11)%256 for i in range(65536))
    # Successful sustained active window, preserving every failure and digest.
    for i in range(20):
        t=time.time()
        status,data=request("httpbingo.org","/range/262144")
        event=dict(index=i,kind="download",start=t,end=time.time(),http=status,bytes=len(data),
                   sha256=hashlib.sha256(data).hexdigest(),expectedSha256=hashlib.sha256(expected).hexdigest())
        events.append(event)
        assert status==200 and data==expected, event
        t=time.time()
        status,data=request("httpbingo.org","/post",upload)
        response=json.loads(data)
        echoed=response["data"]
        prefix="data:application/octet-stream;base64,"
        recovered=base64.b64decode(echoed[len(prefix):]) if echoed.startswith(prefix) else echoed.encode()
        event=dict(index=i,kind="upload-echo",start=t,end=time.time(),http=status,bytes=len(recovered),
                   sha256=hashlib.sha256(recovered).hexdigest(),expectedSha256=hashlib.sha256(upload).hexdigest())
        events.append(event)
        assert status==200 and recovered==upload,event
        # Natural application pacing, not tuned to TLS length entropy.
        time.sleep(max(0,start+(i+1)*6-time.time()))
    status,data=request("example.com","/",secure=False)
    events.append(dict(kind="plain-http",http=status,bytes=len(data),end=time.time()))
    assert status==200 and b"Example Domain" in data
    result["passed"]=True
except Exception as e:
    result["passed"]=False
    result["error"]=repr(e)
finally:
    result["ended"]=time.time()
    (out/"business.json").write_text(json.dumps(result,indent=2))
    print(json.dumps(dict(passed=result["passed"],events=len(events),
        seconds=result["ended"]-start,error=result.get("error"))),flush=True)
raise SystemExit(0 if result["passed"] else 1)
