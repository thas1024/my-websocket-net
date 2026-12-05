import pathlib,subprocess,json,time,hashlib,shutil,os,threading
base=pathlib.Path.cwd();root=base/'tmp/network-resilience-20261110/normal';root.mkdir();exe=pathlib.Path('C:/Users/Administrator/wsnet/wsnet.exe');stamp=time.strftime('%Y%m%d-%H%M%S');result={'stamp':stamp}; samples=[]; stop=threading.Event()
# Stop gates on first business failure; keep deployment running for diagnosis.
try:
 assert not subprocess.run(['powershell','-NoProfile','-Command',"@(Get-Process wsnet -ErrorAction SilentlyContinue).Count"],capture_output=True,text=True,encoding='utf-8').stdout.strip() not in ('0',''), 'unexpected active client; inspect before deployment'
 prior=hashlib.sha256(exe.read_bytes()).hexdigest();backup=exe.with_name(exe.name+'.bak-'+stamp);shutil.copyfile(exe,backup);shutil.copyfile(base/'target/release/wsnet.exe',exe);result.update(client_before=prior,client_after=hashlib.sha256(exe.read_bytes()).hexdigest(),client_backup=str(backup))
 p=subprocess.run([str(exe),'check','--config',str(exe.parent/'client.toml')],capture_output=True,encoding='utf-8');(root/'config-check.log').write_text(p.stdout+p.stderr,encoding='utf-8');assert p.returncode==0
 logs=[(root/'client.stdout.log').open('w'),(root/'client.stderr.log').open('w')];client=subprocess.Popen([str(exe),'run','--config',str(exe.parent/'client.toml')],stdout=logs[0],stderr=logs[1],creationflags=subprocess.CREATE_NO_WINDOW,env=dict(os.environ,RUST_LOG='info'));result['client_pid']=client.pid
 def status():
  p=subprocess.run([str(exe),'status','--json'],capture_output=True,encoding='utf-8',timeout=5);return json.loads(p.stdout) if p.returncode==0 else {}
 for i in range(80):
  value=status()
  if any(h['state']=='ready' for h in value.get('hubs',[])):break
  time.sleep(.5)
 else:raise AssertionError('startup not ready')
 result['initial']=value
 def sampling():
  while not stop.is_set():
   try: samples.append({'at':time.time(),'value':status()})
   except Exception as e: samples.append({'at':time.time(),'error':repr(e)})
   stop.wait(.5)
 thread=threading.Thread(target=sampling);thread.start()
 # Idle and original business driver remain separate windows.
 time.sleep(120);result['after_idle']=status()
 original=base/'tmp/fix-20261109/proof-before/business-curl.py';(root/'business-curl.py').write_text(original.read_text(encoding='utf-8'),encoding='utf-8');(root/'phases.json').write_text('[]')
 with (root/'business.log').open('w') as output:p=subprocess.run(['C:/Users/Administrator/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',str(root/'business-curl.py')],stdout=output,stderr=subprocess.STDOUT)
 result['business_native']=p.returncode;(root/'business.exit').write_text(str(p.returncode));result['final']=status();assert p.returncode==0,'remote original business failure'
 result['bad_samples']=sum(not any(h['state']=='ready' for h in x.get('value',{}).get('hubs',[])) for x in samples);assert result['bad_samples']==0,'non-ready sample during remote window';result['passed']=True
except Exception as e:result.update(passed=False,error=repr(e))
finally:
 stop.set()
 if 'thread' in globals():thread.join(6)
 (root/'samples.json').write_text(json.dumps(samples,indent=2));(root/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
raise SystemExit(0 if result['passed'] else 1)
