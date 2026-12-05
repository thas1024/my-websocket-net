import pathlib,subprocess,threading,http.server,socket,json,os,time,hashlib,sys

base=pathlib.Path.cwd();root=base/'tmp/wreq-integration-20261112/live-final'
exe=base/'target/debug/wsnet.exe';node='C:/Users/Administrator/.workbuddy/runtimes/node/24.22.2/node.exe'
processes=[];logs=[];result={};payload=bytes((i*37+11)&255 for i in range(262144));upload=payload[:65536]
def free():
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
class Target(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def do_GET(self):self.reply(payload)
    def do_POST(self):self.reply(self.rfile.read(int(self.headers['Content-Length'])))
    def reply(self,data):
        self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
target=http.server.ThreadingHTTPServer(('127.0.0.1',0),Target);target.daemon_threads=True
threading.Thread(target=target.serve_forever,daemon=True).start();target_port=target.server_address[1]
def start(args,name,env):
    log=(root/(name+'.log')).open('w',encoding='utf-8');logs.append(log)
    p=subprocess.Popen([str(x) for x in args],stdout=log,stderr=subprocess.STDOUT,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
    processes.append(p);return p
def stop(p):
    if p.poll() is None:p.terminate();p.wait(10)
def status(endpoint):
    p=subprocess.run([str(exe),'status','--json','--endpoint',endpoint],capture_output=True,encoding='utf-8',timeout=5)
    return json.loads(p.stdout) if p.returncode==0 else {}
def ready(endpoint):
    for _ in range(80):
        value=status(endpoint)
        if any(h['state']=='ready' for h in value.get('hubs',[])):return value
        time.sleep(.5)
    raise AssertionError('Client not Ready within 40s')
def business(kind,socks,rounds):
    out=root/kind;out.mkdir();(out/'upload.bin').write_bytes(upload);samples=[];started=time.monotonic();count=0
    def request(post=False):
        nonlocal count
        path=out/f'{count}.body';args=['curl.exe','--silent','--show-error','--fail','--noproxy','','--socks5-hostname',f'127.0.0.1:{socks}','--max-time','18','-o',str(path),'-w','%{http_code}']
        if post:args+=['--data-binary','@'+str(out/'upload.bin')]
        p=subprocess.run(args+[f'http://127.0.0.1:{target_port}/'],capture_output=True,timeout=22)
        (out/f'{count}.stderr').write_bytes(p.stderr)
        expected=upload if post else payload
        samples.append({'index':count,'native':p.returncode,'status':p.stdout.decode(),'bytes':path.stat().st_size if path.exists() else None})
        (out/'attempts.json').write_text(json.dumps(samples,indent=2))
        assert p.returncode==0 and p.stdout==b'200' and path.read_bytes()==expected,f'{kind} business failed: {samples[-1]}'
        count+=1
    request()
    for index in range(rounds):
        request();request(True)
        value=status('wsnet-wreq-'+kind+'-20261112');assert any(h['state']=='ready' for h in value.get('hubs',[])),value
        if kind=='http':time.sleep(max(0,started+(index+1)*6-time.monotonic()))
    summary={'passed':True,'requests':count,'seconds':time.monotonic()-started,'samples':samples}
    (out/'result.json').write_text(json.dumps(summary,indent=2));return summary
try:
    env=dict(os.environ,RUST_LOG='info')
    for key in list(env):
        if key.lower() in ['http_proxy','https_proxy','all_proxy','no_proxy']:env.pop(key)
    env['NO_PROXY']='*'
    hubport,adminport,socks=free(),free(),free();(root/'shared.key').write_text(os.urandom(32).hex());(root/'admin.key').write_text(os.urandom(32).hex())
    key=(root/'shared.key').as_posix()
    hubcfg=f'''[server]
hub_id="wreq-local-hub"
listen="127.0.0.1:{hubport}"
auth_nonce_store="{(root/'nonces.sqlite').as_posix()}"
[server.admin]
listen="127.0.0.1:{adminport}"
key_file="{(root/'admin.key').as_posix()}"
[[nodes]]
id="wreq-local-client"
key_id="local-key"
secret_file="{key}"
[[acl]]
caller="wreq-local-client"
action="connect_address"
host_cidr="127.0.0.1/32"
ports=[{target_port}]
proto="tcp"
allow=true
'''
    (root/'hub.toml').write_text(hubcfg);hub=start([exe,'hub','serve','--config',root/'hub.toml'],'hub',env)
    env['LAB_HUB_PORT']=str(hubport);front=start([node,root/'front.cjs',root],'front',env)
    for _ in range(100):
        if (root/'ready.json').exists():break
        assert front.poll() is None,'front exited';time.sleep(.1)
    origin=json.loads((root/'ready.json').read_text())['origin']
    with (root/'browser.log').open('w',encoding='utf-8') as browser_log:
        browser=subprocess.run([node,str(base/'tools/tls-persona-lab/browser-fresh.cjs'),str(root)],stdout=browser_log,stderr=subprocess.STDOUT,env=env,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
    result['browser_native']=browser.returncode
    for kind,carrier,rounds in [('http','post',2),('ws','ws',2)]:
        text=f'''[client]
node_id="wreq-local-client"
socks_listen="127.0.0.1:{socks}"
carrier="{carrier}"
[[servers]]
hub_id="wreq-local-hub"
url="{origin}"
key_id="local-key"
secret_file="{key}"
priority=1
[router]
final="server"
[transport]
extra_ca_files=["{(root/'ca.pem').as_posix()}"]
page_load_prefix=true
'''
        cfg=root/(kind+'.toml');cfg.write_text(text);(root/'label.txt').write_text('product-'+kind)
        client=start([exe,'run','--config',cfg,'--endpoint','wsnet-wreq-'+kind+'-20261112'],kind+'-client',env)
        initial=ready('wsnet-wreq-'+kind+'-20261112');summary=business(kind,socks,rounds)
        summary['initial']=initial;summary['final']=status('wsnet-wreq-'+kind+'-20261112');result[kind]=summary
        stop(client);time.sleep(1)
    result['passed']=True
except Exception as e:result.update(passed=False,error=repr(e))
finally:
    for p in reversed(processes):stop(p)
    for log in logs:log.close()
    target.shutdown();target.server_close()
    result['task_processes_stopped']=all(p.poll() is not None for p in processes)
    result['binary_sha256']=hashlib.sha256(exe.read_bytes()).hexdigest()
    (root/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps({k:({'requests':v['requests'],'seconds':v['seconds']} if k in ['http','ws'] else v) for k,v in result.items()}),flush=True)
raise SystemExit(0 if result.get('passed') else 1)
