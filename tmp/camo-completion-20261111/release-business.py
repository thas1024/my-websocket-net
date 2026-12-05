import pathlib,subprocess,json,time,threading,sys
r=pathlib.Path.cwd()/'tmp/camo-completion-20261111/release-installed';exe='C:/Users/Administrator/wsnet/wsnet.exe';samples=[];done=threading.Event()
def status():
 p=subprocess.run([exe,'status','--json'],capture_output=True,timeout=5);assert p.returncode==0;return json.loads(p.stdout.decode('utf-8'))
def sample():
 while not done.is_set():
  try:samples.append({'at':time.time(),'status':status()})
  except Exception as e:samples.append({'at':time.time(),'error':repr(e)})
  done.wait(.5)
t=threading.Thread(target=sample);t.start();result={}
try:
 (r/'phases.json').write_text('[]')
 with (r/'business.log').open('w') as log:p=subprocess.run([sys.executable,str(r/'business-curl.py')],stdout=log,stderr=subprocess.STDOUT)
 result['business_native']=p.returncode;(r/'business.exit').write_text(str(p.returncode));assert p.returncode==0
 time.sleep(7);result['final']=status();assert result['final']['counters']['streams_open']==0;assert samples and all(any(h['state']=='ready' for h in s.get('status',{}).get('hubs',[])) for s in samples);result['passed']=True
except Exception as e:result.update(passed=False,error=repr(e))
finally:done.set();t.join(6);(r/'samples.json').write_text(json.dumps(samples,indent=2));(r/'acceptance.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
raise SystemExit(0 if result.get('passed') else 1)
