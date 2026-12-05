import pathlib,subprocess,json,os,time,sys,hashlib,shutil,threading
base=pathlib.Path.cwd();root=base/'tmp/camo-completion-20261111/direct-fetch-local';exe=base/'target/debug/wsnet.exe';original=pathlib.Path('C:/Users/Administrator/wsnet/client.toml');installed_exe=original.parent/'wsnet.exe';before=hashlib.sha256(original.read_bytes()).hexdigest();normal_env=dict(os.environ,RUST_LOG='info');result={};processes=[];files=[];samples=[];done=threading.Event()
def start(args,name,env=None):
 out=(root/(name+'.stdout.log')).open('w',encoding='utf-8');err=(root/(name+'.stderr.log')).open('w',encoding='utf-8');files.extend([out,err]);p=subprocess.Popen(args,stdout=out,stderr=err,env=env,creationflags=subprocess.CREATE_NO_WINDOW);processes.append(p);return p
def status(endpoint):
 p=subprocess.run([str(exe),'status','--json','--endpoint',endpoint],capture_output=True,encoding='utf-8',timeout=5);return json.loads(p.stdout) if p.returncode==0 else {}
try:
 env=dict(normal_env);listener={'kind':'direct-native'}
 client=start([str(exe),'run','--config',str(original),'--endpoint','wsnet-fetch-direct-local-20261111'],'client',env);result.update(client_pid=client.pid,proxy=listener)
 for i in range(80):
  value=status('wsnet-fetch-direct-local-20261111')
  if any(h['state']=='ready' for h in value.get('hubs',[])):break
  if client.poll() is not None:raise AssertionError('Client exited before Ready')
  time.sleep(.5)
 else:raise AssertionError('Client not Ready in 40s')
 result['initial']=value
 def sample():
  while not done.is_set():
   try:samples.append({'at':time.time(),'status':status('wsnet-fetch-direct-local-20261111')})
   except Exception as e:samples.append({'at':time.time(),'error':repr(e)})
   done.wait(.5)
 thread=threading.Thread(target=sample);thread.start();shutil.copyfile(root.parent/'controlled-business.py',root/'business-curl.py');(root/'phases.json').write_text('[]')
 with (root/'business.log').open('w',encoding='utf-8') as output:task=subprocess.run([sys.executable,str(root/'business-curl.py')],stdout=output,stderr=subprocess.STDOUT)
 result['business_native']=task.returncode;(root/'business.exit').write_text(str(task.returncode));assert task.returncode==0,'business failed';time.sleep(7);result['final']=status('wsnet-fetch-direct-local-20261111');assert all(any(h['state']=='ready' for h in s.get('status',{}).get('hubs',[])) for s in samples),'non-ready sample';result['passed']=True
except Exception as e:result.update(passed=False,error=repr(e))
finally:
 done.set()
 if 'thread' in globals():thread.join(6)
 for p in processes:
  if p.poll() is None:p.terminate();p.wait(8)
 (root/'stop.flag').write_text('stop')
 if 'proxy' in globals():
  try:result['proxy_exit']=proxy.wait(8)
  except subprocess.TimeoutExpired:proxy.terminate();proxy.wait(8);result['proxy_forced_stop']=True
 result['production_config_unchanged']=hashlib.sha256(original.read_bytes()).hexdigest()==before
 time.sleep(.25)
 try:
  capture=subprocess.run(['ssh','-o','BatchMode=yes','root@192.168.100.71','python3','/root/wsnet-fetch-headers-20261111/capture-native.py','stop'],capture_output=True,encoding='utf-8',timeout=12)
  (root/'capture-stop.log').write_text(capture.stdout+capture.stderr,encoding='utf-8');result['capture_stop_native']=capture.returncode
  exits=json.loads(capture.stdout);assert capture.returncode==0 and len(exits)==2 and all(int(v)==0 for v in exits.values()),exits
 except Exception as e:result.update(passed=False,capture_error=repr(e))
 restored=start([str(installed_exe),'run','--config',str(original)],'restored-client',normal_env);result['restored_pid']=restored.pid
 (root/'samples.json').write_text(json.dumps(samples,indent=2));(root/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
raise SystemExit(0 if result.get('passed') and result['production_config_unchanged'] else 1)
