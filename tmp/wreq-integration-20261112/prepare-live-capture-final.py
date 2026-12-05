"""Prepare a task-only local Hub TLS/H2/WS observer, retaining raw evidence."""
from pathlib import Path
import datetime, importlib.util, json
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

base=Path.cwd(); out=base/'tmp/wreq-integration-20261112/live-final'
out.mkdir(exist_ok=False)
now=datetime.datetime.now(datetime.timezone.utc)
key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'wsnet local wreq acceptance')])
ca=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
    .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5))
    .not_valid_after(now+datetime.timedelta(days=2)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True)
    .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False).sign(key,hashes.SHA256()))
(out/'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
(out/'leaf.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
(out/'leaf-key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))

s=(base/'tools/tls-persona-lab/capture.cjs').read_text(encoding='utf-8')
s=s.replace("https.get('https://wsnet.thas.cc:8443'+req.url,up=>{", "http.request({host:'127.0.0.1',port:Number(process.env.LAB_HUB_PORT),path:req.url,method:req.method,headers:Object.fromEntries(Object.entries(req.headers).filter(([k])=>!k.startsWith(':')&&!['connection','transfer-encoding'].includes(k)))},up=>{")
s=s.replace("res.writeHead(up.statusCode,{'content-type':up.headers['content-type']||'application/octet-stream'});", "res.writeHead(up.statusCode,Object.fromEntries(Object.entries(up.headers).filter(([k])=>!['connection','transfer-encoding','keep-alive','upgrade'].includes(k))));")
s=s.replace("  proxy.setTimeout(15000,()=>proxy.destroy(Error('upstream timeout')));", "  req.pipe(proxy); req.on('aborted',()=>proxy.destroy());")
s=s.replace("require('../../tmp/e2e-deps/node_modules/playwright-core/lib/utilsBundle.js')", 'require('+json.dumps(str(base/'tmp/e2e-deps/node_modules/playwright-core/lib/utilsBundle.js'))+')')
s=s.replace("    if(req.url!=='/ws-echo'){socket.destroy();return;}", """    if(req.url==='/ws'){
      const up=track(net.connect(Number(process.env.LAB_HUB_PORT),'127.0.0.1',()=>{
        up.write(`${req.method} ${req.url} HTTP/1.1\\r\\n`+req.rawHeaders.reduce((s,v,i)=>s+(i%2?`${v}\\r\\n`:`${v}: `),'')+'\\r\\n');
        if(head.length)up.write(head);socket.pipe(up);up.pipe(socket);
      }));up.on('error',()=>socket.destroy());socket.on('error',()=>up.destroy());
      socket.on('close',()=>up.destroy());up.on('close',()=>socket.destroy());return;
    }
    if(req.url!=='/ws-echo'){socket.destroy();return;}""")
s=s.replace('https://lab.wsnet.invalid:', 'https://localhost:')
(out/'front.cjs').write_text(s,encoding='utf-8')
print(out)
