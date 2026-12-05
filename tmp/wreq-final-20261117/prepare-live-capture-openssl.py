"""Prepare the 11-17 local Hub TLS/H2/WS observer using available OpenSSL CLI.

Same substitutions as tmp/wreq-integration-20261112/prepare-live-capture-final.py;
only the self-signed throwaway CA generation changed because this Python lacks
`cryptography`. No product, assertion or threshold edits.
"""
from pathlib import Path
import json
import subprocess

base = Path.cwd()
out = base / "tmp/wreq-final-20261117/live-final"
out.mkdir(exist_ok=False)

def openssl(*args):
    subprocess.run(["openssl", *args], cwd=out, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

openssl(
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", "leaf-key.pem", "-out", "leaf.pem", "-days", "2",
    "-subj", "/CN=localhost",
    "-addext", "subjectAltName=DNS:localhost",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
)
(out / "ca.pem").write_bytes((out / "leaf.pem").read_bytes())

s = (base / "tools/tls-persona-lab/capture.cjs").read_text(encoding="utf-8")
s = s.replace(
    "https.get('https://wsnet.thas.cc:8443'+req.url,up=>{",
    "http.request({host:'127.0.0.1',port:Number(process.env.LAB_HUB_PORT),path:req.url,method:req.method,headers:Object.fromEntries(Object.entries(req.headers).filter(([k])=>!k.startsWith(':')&&!['connection','transfer-encoding'].includes(k)))},up=>{",
)
s = s.replace(
    "res.writeHead(up.statusCode,{'content-type':up.headers['content-type']||'application/octet-stream'});",
    "res.writeHead(up.statusCode,Object.fromEntries(Object.entries(up.headers).filter(([k])=>!['connection','transfer-encoding','keep-alive','upgrade'].includes(k))));",
)
s = s.replace(
    "  proxy.setTimeout(15000,()=>proxy.destroy(Error('upstream timeout')));",
    "  req.pipe(proxy); req.on('aborted',()=>proxy.destroy());",
)
s = s.replace(
    "require('../../tmp/e2e-deps/node_modules/playwright-core/lib/utilsBundle.js')",
    "require(" + json.dumps(str(base / "tmp/e2e-deps/node_modules/playwright-core/lib/utilsBundle.js")) + ")",
)
s = s.replace(
    "    if(req.url!=='/ws-echo'){socket.destroy();return;}",
    """    if(req.url==='/ws'){
      const up=track(net.connect(Number(process.env.LAB_HUB_PORT),'127.0.0.1',()=>{
        up.write(`${req.method} ${req.url} HTTP/1.1\\r\\n`+req.rawHeaders.reduce((s,v,i)=>s+(i%2?`${v}\\r\\n`:`${v}: `),'')+'\\r\\n');
        if(head.length)up.write(head);socket.pipe(up);up.pipe(socket);
      }));up.on('error',()=>socket.destroy());socket.on('error',()=>up.destroy());
      socket.on('close',()=>up.destroy());up.on('close',()=>socket.destroy());return;
    }
    if(req.url!=='/ws-echo'){socket.destroy();return;}""",
)
s = s.replace("https://lab.wsnet.invalid:", "https://localhost:")
(out / "front.cjs").write_text(s, encoding="utf-8")
print(out)
