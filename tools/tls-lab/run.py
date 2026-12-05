"""Isolated loopback capture and real-Hub probe; never edits product config."""
import datetime
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT=pathlib.Path(__file__).resolve().parents[2]
OUT=pathlib.Path(sys.argv[1]).resolve()
DEPS=ROOT/"tmp/tls-lab-20261109/python-deps"
sys.path.insert(0,str(DEPS))
from curl_cffi import requests, CurlOpt, __version__ as curl_version

def certificates():
    now=datetime.datetime.now(datetime.timezone.utc)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"wsnet isolated TLS lab")])
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(ca_key,hashes.SHA256()))
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    leaf=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"lab.wsnet.invalid")]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.wsnet.invalid")]),critical=False)
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).sign(ca_key,hashes.SHA256()))
    (OUT/"ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (OUT/"leaf.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (OUT/"leaf-key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))

def label(name):
    (OUT/"label.txt").write_text(name)

def curl_suite(ready):
    origin=ready["origin"]
    port=ready["port"]
    checks=[]
    def session(trusted=True,host="lab.wsnet.invalid"):
        return requests.Session(impersonate="chrome152",trust_env=False,
            verify=str(OUT/"ca.pem") if trusted else True,
            curl_options={CurlOpt.RESOLVE:[f"{host}:{port}:127.0.0.1"]})
    label("curl-untrusted")
    with session(False) as client:
        try:client.get(origin+"/",timeout=10)
        except requests.RequestsError as e:
            checks.append(dict(name="untrusted_certificate_rejected",passed=e.code==60,error=str(e)))
        else:raise AssertionError("untrusted CA was accepted")
    label("curl-wrong-host")
    with session(True,"wrong.wsnet.invalid") as client:
        try:client.get(f"https://wrong.wsnet.invalid:{port}/",timeout=10)
        except requests.RequestsError as e:
            checks.append(dict(name="wrong_hostname_rejected",passed=e.code==60,error=str(e)))
        else:raise AssertionError("wrong certificate hostname was accepted")
    for sample in range(3):
        label(f"curl-{sample}")
        with session() as client:
            response=client.get(origin+"/",timeout=20)
            assert response.status_code==200
            checks.append(dict(name="get",sample=sample,status=response.status_code,
                version=response.http_version,bytes=len(response.content),
                sha256=hashlib.sha256(response.content).hexdigest(),passed=True))
    label("curl-streams")
    with session() as client:
        data=bytes((i*37+11)%256 for i in range(65536))
        response=client.post(origin+"/echo",data=data,timeout=10)
        assert response.status_code==200 and response.content==data
        checks.append(dict(name="buffered_post_echo",bytes=len(data),passed=True))
        start=time.monotonic()
        response=client.get(origin+"/sse",stream=True,timeout=10)
        first=None
        data=bytearray()
        for chunk in response.iter_content():
            if first is None:first=time.monotonic()-start
            data.extend(chunk)
        response.close()
        elapsed=time.monotonic()-start
        assert data==b"data: first\n\ndata: last\n\n" and first<1 and elapsed>=1.2
        checks.append(dict(name="sse_streaming",first_ms=first*1000,total_ms=elapsed*1000,passed=True))
        response=client.get(origin+"/cancel",stream=True,timeout=10)
        assert next(response.iter_content())
        response.close()
        deadline=time.monotonic()+3
        while True:
            response=client.get(origin+"/after-cancel",timeout=5)
            if response.json()["cancelled"]>=1:break
            assert time.monotonic()<deadline,"cancel did not close server stream"
            time.sleep(0.1)
        checks.append(dict(name="cancel_observed_server_side_then_reuse",passed=True))
    label("curl-real-hub")
    with requests.Session(impersonate="chrome152",trust_env=False) as client:
        response=client.get("https://wsnet.thas.cc:8443/",timeout=20)
        assert response.status_code==200
        checks.append(dict(name="real_hub_valid_certificate",http=response.status_code,
            version=response.http_version,sha256=hashlib.sha256(response.content).hexdigest(),passed=True))
    result=dict(candidate="curl_cffi",version=curl_version,profile="chrome152 (not Edge157)",
        checks=checks,passed=all(c["passed"] for c in checks),
        limitations=["POST echo is buffered; Rust probe separately checks incremental upload"])
    (OUT/"curl-results.json").write_text(json.dumps(result,indent=2))
    return result

def main():
    OUT.mkdir(parents=True,exist_ok=False)
    certificates()
    results={}
    log=(OUT/"capture.log").open("w")
    process=subprocess.Popen(["node",str(ROOT/"tools/tls-lab/capture.cjs"),str(OUT)],
        cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        for _ in range(100):
            if (OUT/"ready.json").exists():break
            assert process.poll() is None,"capture server exited"
            time.sleep(0.1)
        ready=json.loads((OUT/"ready.json").read_text())
        config=dict(origin=ready["origin"],resolve=f"127.0.0.1:{ready['port']}",ca=str(OUT/"ca.pem"),fixtures=True)
        (OUT/"wreq-local.json").write_text(json.dumps(config))
        (OUT/"wreq-real-hub.json").write_text(json.dumps(dict(origin="https://wsnet.thas.cc:8443")))
        p=subprocess.run(["node",str(ROOT/"tools/tls-lab/browser.cjs"),str(OUT)],
            cwd=ROOT,capture_output=True,text=True,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
        (OUT/"browser.log").write_text(p.stdout+p.stderr)
        results["browser_exit"]=p.returncode
        assert p.returncode==0,"browser baseline failed"
        results["curl"]=curl_suite(ready)
        exe=ROOT/"tmp/tls-lab-20261109/target-windows-188/debug/wsnet-tls-lab.exe"
        results["rust_probe_available"]=exe.is_file()
        assert exe.is_file(),"Rust probe missing; build it before running the full comparison"
        if exe.is_file():
            for kind in ("local","real-hub"):
                label("wreq-"+kind)
                p=subprocess.run([str(exe),str(OUT/f"wreq-{kind}.json")],
                    cwd=ROOT,capture_output=True,text=True,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
                (OUT/f"wreq-{kind}.log").write_text(p.stdout+p.stderr)
                results["wreq_"+kind+"_exit"]=p.returncode
                assert p.returncode==0,f"wreq {kind} failed with native exit {p.returncode}"
    except Exception as e:
        results["error"]=repr(e)
    finally:
        # Windows terminate is explicitly scoped to the helper created above.
        process.terminate()
        process.wait(timeout=10)
        log.close()
        results["capture_stopped"]=process.poll() is not None
        (OUT/"run-result.json").write_text(json.dumps(results,indent=2))
        print(json.dumps(results),flush=True)
    return 1 if "error" in results else 0

if __name__=="__main__":
    raise SystemExit(main())
