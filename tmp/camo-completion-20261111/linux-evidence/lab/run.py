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

def main():
    OUT.mkdir(parents=True,exist_ok=False)
    certificates()
    results={}
    log=(OUT/"capture.log").open("w")
    process=subprocess.Popen(["node",str(ROOT/"tools/tls-persona-lab/capture.cjs"),str(OUT)],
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
        p=subprocess.run(["node",str(ROOT/"tools/tls-persona-lab/browser-fresh.cjs"),str(OUT)],
            cwd=ROOT,capture_output=True,text=True,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
        (OUT/"browser.log").write_text(p.stdout+p.stderr)
        results["browser_exit"]=p.returncode
        assert p.returncode==0,"browser baseline failed"
        exe=ROOT/"tmp/tls-lab-20261109/target-windows-188/debug/wsnet-tls-persona-lab.exe"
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
