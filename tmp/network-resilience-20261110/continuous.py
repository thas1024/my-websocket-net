import pathlib,shutil,json,subprocess,time,socket,threading,http.server,hashlib
base=pathlib.Path.cwd(); old=base/'tmp/network-resilience-20261110/live'; root=base/'tmp/network-resilience-20261110/continuous'; root.mkdir()
for n in ['wsnet.exe','shared.key','admin.key','h2-ca.pem','h2-cert.pem','h2-key.pem']: shutil.copyfile(old/n,root/n)
for n in ['h2-hub.toml','h2-client.toml','h2-front.cjs']:
 s=(old/n).read_text(encoding='utf-8').replace(old.as_posix(),root.as_posix()).replace('28081','28082')
 if n.endswith('cjs'):
  pos=s.index("  if (req.method === 'POST'"); end=s.index('  const headers =',pos)
  s=s[:pos]+'''  while (control.block) {
    await new Promise(resolve => setTimeout(resolve,100));
    if (res.destroyed) return;
    try { control=JSON.parse(fs.readFileSync(path.join(root,'restriction.json'),'utf8')); } catch {control={};}
  }
'''+s[end:]
 (root/n).write_text(s,encoding='utf-8')
active=set(); events=[]; lock=threading.Lock()
class Target(http.server.BaseHTTPRequestHandler):
 def setup(self):
  super().setup()
  with lock: active.add(self.client_address); events.append({'at':time.time(),'event':'open','peer':self.client_address})
 def finish(self):
  try: super().finish()
  finally:
   with lock: active.discard(self.client_address); events.append({'at':time.time(),'event':'close','peer':self.client_address})
 def do_GET(self):
  data=bytes(97+i%26 for i in range(262144)); self.send_response(200); self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
 def log_message(self,*args): pass
server=http.server.ThreadingHTTPServer(('127.0.0.1',28082),Target);threading.Thread(target=server.serve_forever,daemon=True).start()
processes=[]; handles=[]; result={}; samples=[]
def launch(args,name):
 out=(root/(name+'.stdout.log')).open('w');err=(root/(name+'.stderr.log')).open('w'); handles.extend([out,err]);p=subprocess.Popen(args,stdout=out,stderr=err,creationflags=subprocess.CREATE_NO_WINDOW);processes.append(p)
def status():
 p=subprocess.run([str(root/'wsnet.exe'),'status','--json','--endpoint','wsnet-continuous-20261110'],capture_output=True,text=True,timeout=4)
 return json.loads(p.stdout) if p.returncode==0 else {}
def exact(s,n):
 b=b''
 while len(b)<n:
  v=s.recv(n-len(b));assert v;b+=v
 return b
def connect():
 s=socket.create_connection(('127.0.0.1',21081),timeout=18);s.sendall(b'\x05\x01\x00');assert exact(s,2)==b'\x05\x00';s.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+(28082).to_bytes(2,'big'));return s,exact(s,10)
try:
 launch([str(root/'wsnet.exe'),'hub','serve','--config',str(root/'h2-hub.toml')],'hub')
 launch(['C:/Users/Administrator/.workbuddy/runtimes/node/24.22.2/node.exe',str(root/'h2-front.cjs')],'front')
 launch([str(root/'wsnet.exe'),'run','--config',str(root/'h2-client.toml'),'--endpoint','wsnet-continuous-20261110'],'client')
 for i in range(60):
  if status().get('hubs',[{}])[0].get('state')=='ready':break
  time.sleep(.5)
 else: raise AssertionError('startup not Ready')
 s,reply=connect();assert reply[1]==0
 time.sleep(.2);assert len(active)==1
 start=time.time();(root/'restriction.json').write_text('{"block":true}')
 s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
 stop=threading.Event()
 def sample():
  while not stop.is_set():
   samples.append({'at':time.time(),'status':status(),'target_active':len(active)});stop.wait(.25)
 thread=threading.Thread(target=sample);thread.start()
 assert s.recv(1)==b'';result['old_flow_eof_seconds']=time.time()-start;s.close()
 # Keep the restriction in force well beyond all session deadlines.
 while time.time()-start<35:time.sleep(.25)
 s,reply=connect();s.close();result['blocked_new_socks_reply']=reply.hex();assert reply[1]!=0,reply
 result['target_active_while_blocked']=len(active);assert not active
 result['blocked_seconds']=time.time()-start
 (root/'restriction.json').write_text('{}')
 for i in range(90):
  if status().get('hubs',[{}])[0].get('state')=='ready':break
  time.sleep(.5)
 else: raise AssertionError('no recovery within 45s')
 s,reply=connect();assert reply[1]==0;s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n');data=b''
 while True:
  v=s.recv(65536)
  if not v:break
  data+=v
 s.close();head,body=data.split(b'\r\n\r\n',1);assert head.startswith(b'HTTP/1.0 200') and body==bytes(97+i%26 for i in range(262144));result['recovered_bytes']=len(body);result['passed']=True
except Exception as e:result.update(passed=False,error=repr(e))
finally:
 if 'stop' in globals():stop.set();thread.join(6)
 (root/'restriction.json').write_text('{}')
 (root/'processes.json').write_text(json.dumps([{'pid':p.pid,'args':p.args} for p in processes],indent=2))
 for p in reversed(processes):
  if p.poll() is None:p.terminate();p.wait(8)
 for f in handles:f.close()
 server.shutdown();(root/'samples.json').write_text(json.dumps(samples,indent=2));(root/'target-events.json').write_text(json.dumps(events,indent=2));(root/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
raise SystemExit(0 if result['passed'] else 1)
