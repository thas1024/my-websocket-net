import socket,struct,datetime,pathlib,subprocess,json,os,time,sys,hashlib,shutil,threading
base=pathlib.Path.cwd();root=base/'tmp/traffic-evidence-20261111/h2-recovery-bounded';exe=pathlib.Path('C:/Users/Administrator/wsnet/wsnet.exe');original=exe.parent/'client.toml';before=hashlib.sha256(original.read_bytes()).hexdigest();normal_env=dict(os.environ,RUST_LOG='info');result={};processes=[];files=[];samples=[];done=threading.Event()
def start(args,name,env=None):
 out=(root/(name+'.stdout.log')).open('w',encoding='utf-8');err=(root/(name+'.stderr.log')).open('w',encoding='utf-8');files.extend([out,err]);p=subprocess.Popen(args,stdout=out,stderr=err,env=env,creationflags=subprocess.CREATE_NO_WINDOW);processes.append(p);return p
def status(endpoint):
 p=subprocess.run([str(exe),'status','--json','--endpoint',endpoint],capture_output=True,encoding='utf-8',timeout=5);return json.loads(p.stdout) if p.returncode==0 else {}
try:
 proxy=start(['C:/Users/Administrator/.workbuddy/runtimes/node/24.22.2/node.exe',str(root.parent/'h2-recovery-bounded-proxy.cjs')],'proxy')
 for i in range(100):
  if (root/'listener.json').exists():break
  if proxy.poll() is not None:raise AssertionError('proxy exited before listen')
  time.sleep(.1)
 else:raise AssertionError('proxy startup timeout')
 listener=json.loads((root/'listener.json').read_text());env=dict(normal_env)
 for k in ['HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY','http_proxy','https_proxy','all_proxy','no_proxy']:env.pop(k,None)
 env.update(RUST_LOG='info,wsnet_session::engine=debug,wsnet_node::hub=debug,wsnet_node::http=debug',WSNET_A1_CLOSE_DIAG='1',HTTPS_PROXY=f'http://127.0.0.1:{listener["port"]}',HTTP_PROXY=f'http://127.0.0.1:{listener["port"]}',NO_PROXY='')
 client=start([str(exe),'run','--config',str(root/'client.toml'),'--endpoint','wsnet-h2-recover-bounded-20261111'],'client',env);result.update(client_pid=client.pid,proxy=listener)
 for i in range(80):
  value=status('wsnet-h2-recover-bounded-20261111')
  if any(h['state']=='ready' for h in value.get('hubs',[])):break
  if client.poll() is not None:raise AssertionError('Client exited before Ready')
  time.sleep(.5)
 else:raise AssertionError('Client not Ready in 40s')
 result['initial']=value
 def sample():
  while not done.is_set():
   try:samples.append({'at':time.time(),'status':status('wsnet-h2-recover-bounded-20261111')})
   except Exception as e:samples.append({'at':time.time(),'error':repr(e)})
   done.wait(.05)
 thread=threading.Thread(target=sample);thread.start()
 def chunk(i,n,salt):return struct.pack('!I',i)+bytes((j+i*salt)%256 for j in range(n-4))
 info=json.loads((root/'target-info.json').read_text());sock=socket.create_connection(('127.0.0.1',11080),timeout=18)
 def exact(n):
  b=b''
  while len(b)<n:
   more=sock.recv(n-len(b));assert more,'SOCKS handshake EOF';b+=more
  return b
 sock.sendall(b'\x05\x01\x00');greeting=exact(2);result['socks_greeting']=greeting.hex();assert greeting==b'\x05\x00';sock.sendall(b'\x05\x01\x00\x04'+socket.inet_pton(socket.AF_INET6,info['address'])+info['port'].to_bytes(2,'big'));reply=exact(10);result['socks_reply']=reply.hex();assert reply[:2]==b'\x05\x00',reply.hex()
 upload_errors=[]
 def upload():
  try:
   for i in range(128):sock.sendall(chunk(i,4096,37));time.sleep(.04)
   sock.shutdown(socket.SHUT_WR)
  except Exception as e:upload_errors.append(repr(e))
 sender=threading.Thread(target=upload);sender.start();data=bytearray();injected=None;started=time.time()
 while True:
  b=sock.recv(65536)
  if not b:break
  data.extend(b)
  if injected is None and len(data)>=262144:
   injected=time.time();(root/'eject.flag').write_text('once');result['injected_at']=injected;result['bytes_before_injection']=len(data)
 result['received_before_eof']=len(data);result['eof_after_seconds']=time.time()-started;sender.join(5);result['upload_errors']=upload_errors;sock.close();expected=b''.join(chunk(i,8192,13) for i in range(256));assert data==expected,f'download loss/order/duplication: {len(data)}/{len(expected)}';assert not sender.is_alive() and not upload_errors,upload_errors;assert injected is not None;result.update(download_bytes=len(data),download_sha256=hashlib.sha256(data).hexdigest(),upload_bytes=128*4096,seconds=time.time()-started)
 for i in range(40):
  value=status('wsnet-h2-recover-bounded-20261111')
  if any(h['state']=='ready' for h in value.get('hubs',[])):break
  time.sleep(.25)
 else:raise AssertionError('did not return Ready')
 result['final']=value;time.sleep(1)
 auth=[]
 for line in (root/'client.stderr.log').read_text(encoding='utf-8').splitlines():
  if 'wsnet hub session authenticated' in line:auth.append(datetime.datetime.fromisoformat(line.split()[0].replace('Z','+00:00')).timestamp())
 result['auth_times']=auth;assert auth and not any(t>injected for t in auth),'new authentication replaced original flow';result['sample_states']=list(dict.fromkeys(','.join(h['state'] for h in x.get('status',{}).get('hubs',[])) for x in samples));result['passed']=True
except Exception as e:result.update(passed=False,error=repr(e));time.sleep(2)
finally:
 done.set()
 if 'thread' in globals():thread.join(6)
 for p in processes[1:]:
  if p.poll() is None:p.terminate();p.wait(8)
 (root/'stop.flag').write_text('stop')
 if 'proxy' in globals():
  try:result['proxy_exit']=proxy.wait(8)
  except subprocess.TimeoutExpired:proxy.terminate();proxy.wait(8);result['proxy_forced_stop']=True
 result['production_config_unchanged']=hashlib.sha256(original.read_bytes()).hexdigest()==before
 restored=start([str(exe),'run','--config',str(original)],'restored-client',normal_env);result['restored_pid']=restored.pid
 (root/'samples.json').write_text(json.dumps(samples,indent=2));(root/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
raise SystemExit(0 if result.get('passed') and result['production_config_unchanged'] else 1)
